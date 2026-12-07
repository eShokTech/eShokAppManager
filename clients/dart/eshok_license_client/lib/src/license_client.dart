import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';

import 'canonical_json.dart';
import 'models.dart';
import 'transport.dart';

class LicenseClient {
  LicenseClient({
    required String baseUrl,
    required String productCode,
    required String trustedPublicKey,
    required this.store,
    LicenseTransport? transport,
    DateTime Function()? clock,
    Duration clockSkewTolerance = const Duration(minutes: 5),
    Set<String> requiredPermissions = const {'use'},
  }) : productCode = productCode.trim().toLowerCase(),
       _transport = transport ?? IoLicenseTransport(baseUrl),
       _ownsTransport = transport == null,
       _clock = clock ?? DateTime.now,
       clockSkewTolerance = clockSkewTolerance,
       requiredPermissions = Set.unmodifiable(requiredPermissions) {
    if (this.productCode.isEmpty) {
      throw ArgumentError.value(
        productCode,
        'productCode',
        'Must not be empty.',
      );
    }
    if (clockSkewTolerance.isNegative) {
      throw ArgumentError.value(
        clockSkewTolerance,
        'clockSkewTolerance',
        'Must not be negative.',
      );
    }
    try {
      _trustedPublicKeyBytes = base64.decode(trustedPublicKey);
    } on FormatException {
      throw ArgumentError(
        'The trusted Ed25519 public key is not valid Base64.',
      );
    }
    if (_trustedPublicKeyBytes.length != 32) {
      throw ArgumentError('The trusted Ed25519 public key must be 32 bytes.');
    }
    _trustedPublicKey = base64.encode(_trustedPublicKeyBytes);
  }

  static const _stateKey = 'eshok.license.state.v1';
  static const _installationIdKey = 'eshok.license.installation_id.v1';

  final String productCode;
  final LicenseKeyValueStore store;
  final LicenseTransport _transport;
  final bool _ownsTransport;
  final DateTime Function() _clock;
  final Duration clockSkewTolerance;
  final Set<String> requiredPermissions;

  late final List<int> _trustedPublicKeyBytes;
  late final String _trustedPublicKey;

  /// Returns a random installation identifier that remains stable in secure
  /// storage. It is not derived from IMEI, serial number, Android ID or other
  /// hardware identifiers.
  Future<String> getOrCreateInstallationId() async {
    final existing = await store.read(_installationIdKey);
    if (existing != null && _isValidInstallationId(existing)) {
      return existing;
    }
    final created = _newUuidV4();
    await store.write(_installationIdKey, created);
    return created;
  }

  /// Activates this installation and stores its token and signed documents.
  ///
  /// The activation code is sent once and is never written to local storage.
  Future<LicenseCheckResult> activate({
    required String licenseId,
    required String activationCode,
    String? deviceLabel,
  }) async {
    final normalizedLicenseId = licenseId.trim();
    final normalizedCode = activationCode.trim();
    if (normalizedLicenseId.isEmpty ||
        normalizedCode.length < 20 ||
        normalizedCode.length > 128) {
      throw const LicenseClientException(
        'INVALID_ACTIVATION_INPUT',
        'The license ID or activation code is invalid.',
      );
    }

    final installationId = await getOrCreateInstallationId();
    final response = await _transport.post(
      '/api/v1/licenses/${Uri.encodeComponent(normalizedLicenseId)}/activate',
      {
        'activation_code': normalizedCode,
        'installation_id': installationId,
        if (deviceLabel != null && deviceLabel.trim().isNotEmpty)
          'device_label': deviceLabel.trim().length > 120
              ? deviceLabel.trim().substring(0, 120)
              : deviceLabel.trim(),
      },
    );

    final activationToken = _stringValue(response['activation_token']);
    final activationId = _stringValue(response['activation_id']);
    if (activationToken == null ||
        activationToken.length < 20 ||
        activationToken.length > 256 ||
        activationId == null ||
        activationId.isEmpty) {
      throw const LicenseClientException(
        'INVALID_ACTIVATION_RESPONSE',
        'The activation response is incomplete.',
      );
    }

    final artifacts = await _verifyArtifacts(
      response,
      expectedLicenseId: normalizedLicenseId,
      expectedInstallationId: installationId,
      expectedActivationId: activationId,
    );
    final now = _utcNow();
    _ensureServerClockIsPlausible(artifacts.serverValidatedAt, now);

    final state = <String, Object?>{
      'schema_version': 1,
      'license_id': normalizedLicenseId,
      'installation_id': installationId,
      'activation_id': activationId,
      'activation_token': activationToken,
      'license_document': artifacts.licenseDocument,
      'signature': artifacts.licenseSignature,
      'validation_receipt': artifacts.receipt,
      'receipt_signature': artifacts.receiptSignature,
      'server_status': 'active',
      'last_seen_utc': _laterOf(
        now,
        artifacts.serverValidatedAt,
      ).toIso8601String(),
    };
    await _saveState(state);
    return _resultFromArtifacts(
      LicenseStatus.active,
      artifacts,
      message: 'License activated and verified.',
    );
  }

  /// Checks the cached authorization without contacting the server.
  ///
  /// This method verifies both Ed25519 signatures on every check, checks the
  /// pinned public key, product, installation binding, validity dates,
  /// offline deadline, and local clock rollback marker.
  Future<LicenseCheckResult> checkLocal() async {
    final raw = await store.read(_stateKey);
    if (raw == null) {
      return const LicenseCheckResult(
        status: LicenseStatus.unactivated,
        message: 'No license is activated on this installation.',
      );
    }

    try {
      final state = _decodeState(raw);
      final artifacts = await _verifyCachedState(state);
      final installationId = await getOrCreateInstallationId();
      if (state['installation_id'] != installationId) {
        return _invalidResult(
          'The license belongs to a different installation.',
        );
      }

      final serverStatus = _statusFromServer(state['server_status']);
      if (serverStatus != LicenseStatus.active) {
        return _resultFromArtifacts(
          serverStatus,
          artifacts,
          message:
              'The server last reported the license as ${serverStatus.name}.',
        );
      }

      final now = _utcNow();
      final lastSeen = _parseTimestamp(state['last_seen_utc'], 'last_seen_utc');
      if (now.add(clockSkewTolerance).isBefore(lastSeen)) {
        return _resultFromArtifacts(
          LicenseStatus.clockRollback,
          artifacts,
          message:
              'The device clock moved backwards. Correct the device date and time.',
        );
      }

      final document = artifacts.licenseDocument;
      final notBefore = _parseTimestamp(document['not_before'], 'not_before');
      final expiresAt = document['expires_at'] == null
          ? null
          : _parseTimestamp(document['expires_at'], 'expires_at');

      if (now.isBefore(notBefore)) {
        return _resultFromArtifacts(
          LicenseStatus.pending,
          artifacts,
          message: 'The license validity period has not started yet.',
        );
      }
      if (expiresAt != null && !now.isBefore(expiresAt)) {
        return _resultFromArtifacts(
          LicenseStatus.expired,
          artifacts,
          message: 'The license has expired.',
        );
      }
      if (!now.isBefore(artifacts.offlineValidUntil)) {
        return _resultFromArtifacts(
          LicenseStatus.offlineExpired,
          artifacts,
          message:
              'The offline grace period has ended. Connect to validate again.',
        );
      }

      if (now.isAfter(lastSeen)) {
        state['last_seen_utc'] = now.toIso8601String();
        await _saveState(state);
      }
      return _resultFromArtifacts(
        LicenseStatus.active,
        artifacts,
        message: 'The cached license and offline receipt are valid.',
      );
    } on LicenseClientException catch (error) {
      return _invalidResult(error.message);
    } on FormatException {
      return _invalidResult('The saved license data is corrupted.');
    } on TypeError {
      return _invalidResult('The saved license data is incomplete.');
    }
  }

  /// Contacts the authority and refreshes the signed validation receipt.
  ///
  /// If the network is unavailable, this method throws. Call [checkLocal]
  /// separately to decide whether the cached offline authorization still works.
  Future<LicenseCheckResult> validateOnline() async {
    final raw = await store.read(_stateKey);
    if (raw == null) {
      throw const LicenseClientException(
        'NOT_ACTIVATED',
        'Activate a license before validating it.',
      );
    }

    final state = _decodeState(raw);
    final cached = await _verifyCachedState(state);
    final installationId = await getOrCreateInstallationId();
    if (state['installation_id'] != installationId) {
      throw const LicenseClientException(
        'INSTALLATION_MISMATCH',
        'The saved license belongs to a different installation.',
      );
    }

    final licenseId = _stringValue(state['license_id']);
    final activationToken = _stringValue(state['activation_token']);
    final activationId = _stringValue(state['activation_id']);
    if (licenseId == null || activationToken == null || activationId == null) {
      throw const LicenseClientException(
        'INVALID_LOCAL_STATE',
        'The saved activation is incomplete.',
      );
    }

    final response = await _transport.post(
      '/api/v1/licenses/${Uri.encodeComponent(licenseId)}/validate',
      {'activation_token': activationToken},
    );

    if (response['valid'] is! bool) {
      throw const LicenseClientException(
        'INVALID_VALIDATION_RESPONSE',
        'The validation response is incomplete.',
      );
    }
    if (response['valid'] == false) {
      final status = _statusFromServer(response['status']);
      if (status == LicenseStatus.invalid) {
        throw const LicenseClientException(
          'INVALID_VALIDATION_RESPONSE',
          'The server returned an unknown license status.',
        );
      }
      state['server_status'] = _serverStatusValue(status);
      state['last_server_check_utc'] = _utcNow().toIso8601String();
      await _saveState(state);
      return _resultFromArtifacts(
        status,
        cached,
        message: 'The server reports that this license is ${status.name}.',
      );
    }

    if (response['license_id'] != licenseId || response['status'] != 'active') {
      throw const LicenseClientException(
        'INVALID_VALIDATION_RESPONSE',
        'The validation response does not match the saved license.',
      );
    }

    final artifacts = await _verifyArtifacts(
      response,
      expectedLicenseId: licenseId,
      expectedInstallationId: installationId,
      expectedActivationId: activationId,
    );
    final now = _utcNow();
    _ensureServerClockIsPlausible(artifacts.serverValidatedAt, now);

    state
      ..['license_document'] = artifacts.licenseDocument
      ..['signature'] = artifacts.licenseSignature
      ..['validation_receipt'] = artifacts.receipt
      ..['receipt_signature'] = artifacts.receiptSignature
      ..['server_status'] = 'active'
      ..['last_server_check_utc'] = artifacts.serverValidatedAt
          .toIso8601String()
      ..['last_seen_utc'] = _laterOf(
        now,
        artifacts.serverValidatedAt,
      ).toIso8601String();
    await _saveState(state);

    return _resultFromArtifacts(
      LicenseStatus.active,
      artifacts,
      message: 'The server validated the license successfully.',
    );
  }

  /// Removes the cached activation. The stable installation ID is retained.
  Future<void> clearActivation() => store.delete(_stateKey);

  void close() {
    if (_ownsTransport && _transport is IoLicenseTransport) {
      _transport.close();
    }
  }

  Future<_VerifiedArtifacts> _verifyCachedState(
    Map<String, Object?> state,
  ) async {
    if (state['schema_version'] != 1) {
      throw const LicenseClientException(
        'UNSUPPORTED_LOCAL_STATE',
        'The saved license state version is not supported.',
      );
    }
    final licenseId = _stringValue(state['license_id']);
    final installationId = _stringValue(state['installation_id']);
    final activationId = _stringValue(state['activation_id']);
    final document = _stringMap(state['license_document']);
    final receipt = _stringMap(state['validation_receipt']);
    if (licenseId == null ||
        installationId == null ||
        activationId == null ||
        document == null ||
        receipt == null) {
      throw const LicenseClientException(
        'INVALID_LOCAL_STATE',
        'The saved license identity is incomplete.',
      );
    }
    return _verifyArtifacts(
      {
        'public_key': _trustedPublicKey,
        'license_document': document,
        'signature': state['signature'],
        'validation_receipt': receipt,
        'receipt_signature': state['receipt_signature'],
        'server_validated_at': receipt['validated_at'],
        'offline_valid_until': receipt['offline_valid_until'],
      },
      expectedLicenseId: licenseId,
      expectedInstallationId: installationId,
      expectedActivationId: activationId,
    );
  }

  Future<_VerifiedArtifacts> _verifyArtifacts(
    Map<String, Object?> response, {
    required String expectedLicenseId,
    required String expectedInstallationId,
    required String expectedActivationId,
  }) async {
    final responsePublicKey = _stringValue(response['public_key']);
    if (responsePublicKey == null) {
      throw const LicenseClientException(
        'MISSING_PUBLIC_KEY',
        'The server response did not include a public key.',
      );
    }

    List<int> responseKeyBytes;
    try {
      responseKeyBytes = base64.decode(responsePublicKey);
    } on FormatException {
      throw const LicenseClientException(
        'INVALID_PUBLIC_KEY',
        'The server returned an invalid public key.',
      );
    }
    if (!_sameBytes(responseKeyBytes, _trustedPublicKeyBytes)) {
      throw const LicenseClientException(
        'UNTRUSTED_SIGNING_KEY',
        'The server signing key does not match the key pinned in this product.',
      );
    }

    final document = _stringMap(response['license_document']);
    final signature = _stringValue(response['signature']);
    if (document == null || signature == null) {
      throw const LicenseClientException(
        'MISSING_LICENSE_DOCUMENT',
        'The signed license document is missing.',
      );
    }

    final documentKeyId = await _trustedKeyId();
    if (document['schema_version'] != 1 ||
        document['key_id'] != documentKeyId ||
        document['license_id'] != expectedLicenseId ||
        _stringValue(document['product_code'])?.toLowerCase() != productCode) {
      throw const LicenseClientException(
        'LICENSE_IDENTITY_MISMATCH',
        'The signed document belongs to another key, license or product.',
      );
    }

    final subject = _stringValue(document['subject']);
    final permissionsValue = document['permissions'];
    final permissions = permissionsValue is List
        ? permissionsValue.whereType<String>().toList(growable: false)
        : <String>[];
    final graceDays = document['offline_grace_days'];
    final permissionsLength = permissionsValue is List
        ? permissionsValue.length
        : -1;
    final maxActivations = document['max_activations'];
    if (subject == null ||
        permissions.isEmpty ||
        permissions.length != permissionsLength ||
        graceDays is! int ||
        graceDays < 0 ||
        graceDays > 30 ||
        maxActivations is! int ||
        maxActivations < 1 ||
        maxActivations > 100) {
      throw const LicenseClientException(
        'INVALID_LICENSE_DOCUMENT',
        'The signed license document contains invalid fields.',
      );
    }
    if (!permissions.toSet().containsAll(requiredPermissions)) {
      throw const LicenseClientException(
        'MISSING_PERMISSION',
        'The license does not include all permissions required by this product.',
      );
    }

    final issuedAt = _parseTimestamp(document['issued_at'], 'issued_at');
    final notBefore = _parseTimestamp(document['not_before'], 'not_before');
    final expiresAt = document['expires_at'] == null
        ? null
        : _parseTimestamp(document['expires_at'], 'expires_at');
    if (expiresAt != null && !expiresAt.isAfter(notBefore)) {
      throw const LicenseClientException(
        'INVALID_LICENSE_DATES',
        'The signed license document contains an invalid validity period.',
      );
    }

    if (!await _verifySignature(document, signature)) {
      throw const LicenseClientException(
        'INVALID_LICENSE_SIGNATURE',
        'The license document signature is invalid.',
      );
    }

    final receipt = _stringMap(response['validation_receipt']);
    final receiptSignature = _stringValue(response['receipt_signature']);
    if (receipt == null || receiptSignature == null) {
      throw const LicenseClientException(
        'MISSING_VALIDATION_RECEIPT',
        'The signed validation receipt is missing.',
      );
    }

    if (receipt['schema_version'] != 1 ||
        receipt['document_type'] != 'license_validation_receipt' ||
        receipt['key_id'] != documentKeyId ||
        receipt['license_id'] != expectedLicenseId ||
        receipt['installation_id'] != expectedInstallationId ||
        receipt['activation_id'] != expectedActivationId) {
      throw const LicenseClientException(
        'RECEIPT_IDENTITY_MISMATCH',
        'The signed receipt does not match this license installation.',
      );
    }

    if (!await _verifySignature(receipt, receiptSignature)) {
      throw const LicenseClientException(
        'INVALID_RECEIPT_SIGNATURE',
        'The validation receipt signature is invalid.',
      );
    }

    final validatedAt = _parseTimestamp(
      receipt['validated_at'],
      'validated_at',
    );
    final offlineValidUntil = _parseTimestamp(
      receipt['offline_valid_until'],
      'offline_valid_until',
    );
    final serverValidatedAt = _parseTimestamp(
      response['server_validated_at'],
      'server_validated_at',
    );
    final responseOfflineUntil = _parseTimestamp(
      response['offline_valid_until'],
      'offline_valid_until',
    );
    if (issuedAt.isAfter(serverValidatedAt) ||
        !validatedAt.isAtSameMomentAs(serverValidatedAt) ||
        !offlineValidUntil.isAtSameMomentAs(responseOfflineUntil) ||
        !offlineValidUntil.isAtSameMomentAs(
          validatedAt.add(Duration(days: graceDays)),
        )) {
      throw const LicenseClientException(
        'INVALID_OFFLINE_DEADLINE',
        'The signed offline deadline does not match the license grace period.',
      );
    }

    return _VerifiedArtifacts(
      licenseDocument: document,
      licenseSignature: signature,
      receipt: receipt,
      receiptSignature: receiptSignature,
      serverValidatedAt: serverValidatedAt,
      offlineValidUntil: offlineValidUntil,
      permissions: permissions,
      subject: subject,
    );
  }

  Future<bool> _verifySignature(
    Map<String, Object?> document,
    String encodedSignature,
  ) async {
    try {
      final signatureBytes = base64.decode(encodedSignature);
      if (signatureBytes.length != 64) return false;
      final publicKey = SimplePublicKey(
        _trustedPublicKeyBytes,
        type: KeyPairType.ed25519,
      );
      final signature = Signature(signatureBytes, publicKey: publicKey);
      return await Ed25519().verify(
        utf8.encode(canonicalLicenseJson(document)),
        signature: signature,
      );
    } on FormatException {
      return false;
    } on ArgumentError {
      return false;
    }
  }

  Future<String> _trustedKeyId() async {
    final hash = await Sha256().hash(_trustedPublicKeyBytes);
    return hash.bytes
        .take(8)
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
  }

  void _ensureServerClockIsPlausible(DateTime serverTime, DateTime localTime) {
    final difference = serverTime.difference(localTime).inMicroseconds.abs();
    if (difference > clockSkewTolerance.inMicroseconds) {
      throw const LicenseClientException(
        'CLOCK_SKEW',
        'The device date or time differs too much from the license server.',
      );
    }
  }

  Future<void> _saveState(Map<String, Object?> state) {
    return store.write(_stateKey, jsonEncode(state));
  }

  Map<String, Object?> _decodeState(String raw) {
    final decoded = jsonDecode(raw);
    return _stringMap(decoded) ??
        (throw const LicenseClientException(
          'INVALID_LOCAL_STATE',
          'The saved license data is not valid JSON.',
        ));
  }

  DateTime _utcNow() => _clock().toUtc();

  LicenseCheckResult _resultFromArtifacts(
    LicenseStatus status,
    _VerifiedArtifacts artifacts, {
    String? message,
  }) {
    return LicenseCheckResult(
      status: status,
      licenseId: _stringValue(artifacts.licenseDocument['license_id']),
      productCode: _stringValue(artifacts.licenseDocument['product_code']),
      subject: artifacts.subject,
      permissions: artifacts.permissions,
      offlineValidUntil: artifacts.offlineValidUntil,
      message: message,
      licenseMode: _stringValue(artifacts.licenseDocument['license_mode']),
      profileName: _stringValue(
        artifacts.licenseDocument['license_profile_name'],
      ),
      maxBranches: _integerValue(artifacts.licenseDocument['branch_limit']),
      maxDevicesTotal: _integerValue(
        artifacts.licenseDocument['max_devices_total'],
      ),
      maxDevicesPerBranch: _integerValue(
        artifacts.licenseDocument['devices_per_branch'],
      ),
      features: _stringList(artifacts.licenseDocument['features']),
    );
  }

  LicenseCheckResult _invalidResult(String message) {
    return LicenseCheckResult(
      status: LicenseStatus.invalid,
      productCode: productCode,
      message: message,
    );
  }

  LicenseStatus _statusFromServer(Object? value) {
    return switch (value) {
      'active' => LicenseStatus.active,
      'pending' => LicenseStatus.pending,
      'expired' => LicenseStatus.expired,
      'revoked' => LicenseStatus.revoked,
      'suspended' => LicenseStatus.suspended,
      _ => LicenseStatus.invalid,
    };
  }

  String _serverStatusValue(LicenseStatus value) {
    return switch (value) {
      LicenseStatus.active => 'active',
      LicenseStatus.pending => 'pending',
      LicenseStatus.expired => 'expired',
      LicenseStatus.revoked => 'revoked',
      LicenseStatus.suspended => 'suspended',
      _ => 'invalid',
    };
  }

  static Map<String, Object?>? _stringMap(Object? value) {
    if (value is! Map) return null;
    final result = <String, Object?>{};
    for (final entry in value.entries) {
      if (entry.key is! String) return null;
      result[entry.key as String] = entry.value;
    }
    return result;
  }

  static String? _stringValue(Object? value) {
    return value is String && value.isNotEmpty ? value : null;
  }

  static List<String> _stringList(Object? value) {
    if (value is! List) return const [];
    return value.whereType<String>().where((item) => item.isNotEmpty).toList();
  }

  static int? _integerValue(Object? value) {
    if (value is int) return value;
    if (value is num && value.isFinite) return value.toInt();
    return null;
  }

  static DateTime _parseTimestamp(Object? value, String field) {
    if (value is! String ||
        !RegExp(
          r'(?:Z|[+-][0-9]{2}:[0-9]{2})$',
          caseSensitive: false,
        ).hasMatch(value)) {
      throw LicenseClientException(
        'INVALID_TIMESTAMP',
        'The signed document has an invalid $field timestamp.',
      );
    }
    try {
      return DateTime.parse(value).toUtc();
    } on FormatException {
      throw LicenseClientException(
        'INVALID_TIMESTAMP',
        'The signed document has an invalid $field timestamp.',
      );
    }
  }

  static bool _sameBytes(List<int> left, List<int> right) {
    if (left.length != right.length) return false;
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  static bool _isValidInstallationId(String value) {
    return RegExp(
      r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
      caseSensitive: false,
    ).hasMatch(value);
  }

  static String _newUuidV4() {
    final random = Random.secure();
    final bytes = List<int>.generate(16, (_) => random.nextInt(256));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    final hex = bytes
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
        '${hex.substring(12, 16)}-${hex.substring(16, 20)}-'
        '${hex.substring(20)}';
  }

  static DateTime _laterOf(DateTime first, DateTime second) {
    return first.isAfter(second) ? first : second;
  }
}

class _VerifiedArtifacts {
  const _VerifiedArtifacts({
    required this.licenseDocument,
    required this.licenseSignature,
    required this.receipt,
    required this.receiptSignature,
    required this.serverValidatedAt,
    required this.offlineValidUntil,
    required this.permissions,
    required this.subject,
  });

  final Map<String, Object?> licenseDocument;
  final String licenseSignature;
  final Map<String, Object?> receipt;
  final String receiptSignature;
  final DateTime serverValidatedAt;
  final DateTime offlineValidUntil;
  final List<String> permissions;
  final String subject;
}
