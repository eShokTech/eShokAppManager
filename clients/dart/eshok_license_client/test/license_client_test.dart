import 'dart:convert';

import 'package:eshok_license_client/eshok_license_client.dart';
import 'package:test/test.dart';

const _publicKey = 'A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=';
const _licenseSignature =
    'y4bTHO+/FDlM1GfrlQ71VNaAapL6cy30PdJb4Evw6Ks3Qx5hzj6P+Og2Ob7tJaEyPS4dE2N8ZFFuip+UChYIAA==';
const _receiptSignature =
    'DihbGeqQjbWheQfcuiBAQ1zieF60vQe3Aex5cMUx8TfeR1W0FNpfPZFcBAUgV2zGQMJ2AXekDPk90kQ9NF4KBA==';
const _activationCode = 'EAM1-fixture-secret-not-for-production';
const _activationToken =
    'fixture-activation-token-012345678901234567890123456789';
const _installationId = '8f14e45f-ea6d-4a2f-9c31-7a6b5d4e3f20';
const _licenseId = 'lic-test-0001';

final _licenseDocument = <String, Object?>{
  'schema_version': 1,
  'license_id': _licenseId,
  'product_code': 'eshokfix',
  'product_name': 'eShokFix',
  'subject': 'Técnico Pérez',
  'permissions': ['use', 'updates'],
  'max_activations': 2,
  'issued_at': '2026-12-01T00:00:00+00:00',
  'not_before': '2026-11-30T00:00:00+00:00',
  'expires_at': '2027-12-01T00:00:00+00:00',
  'offline_grace_days': 7,
  'key_id': '56475aa75463474c',
};

final _receipt = <String, Object?>{
  'schema_version': 1,
  'document_type': 'license_validation_receipt',
  'license_id': _licenseId,
  'activation_id': 'activation-test-001',
  'installation_id': _installationId,
  'validated_at': '2026-12-01T00:00:00+00:00',
  'offline_valid_until': '2026-12-08T00:00:00+00:00',
  'key_id': '56475aa75463474c',
};

Map<String, Object?> _activationResponse() => {
  'activation_id': 'activation-test-001',
  'activation_token': _activationToken,
  'license_document': _licenseDocument,
  'signature': _licenseSignature,
  'public_key': _publicKey,
  'validation_receipt': _receipt,
  'receipt_signature': _receiptSignature,
  'server_validated_at': '2026-12-01T00:00:00+00:00',
  'offline_valid_until': '2026-12-08T00:00:00+00:00',
};

Map<String, Object?> _validationResponse() => {
  'valid': true,
  'status': 'active',
  'license_id': _licenseId,
  'license_document': _licenseDocument,
  'signature': _licenseSignature,
  'public_key': _publicKey,
  'validation_receipt': _receipt,
  'receipt_signature': _receiptSignature,
  'server_validated_at': '2026-12-01T00:00:00+00:00',
  'offline_valid_until': '2026-12-08T00:00:00+00:00',
};

class MemoryLicenseStore implements LicenseKeyValueStore {
  final Map<String, String> values = {};

  @override
  Future<String?> read(String key) async => values[key];

  @override
  Future<void> write(String key, String value) async {
    values[key] = value;
  }

  @override
  Future<void> delete(String key) async {
    values.remove(key);
  }
}

class FakeLicenseTransport implements LicenseTransport {
  Map<String, Object?> activation = _activationResponse();
  Map<String, Object?> validation = _validationResponse();
  final List<(String, Map<String, Object?>)> requests = [];

  @override
  Future<Map<String, Object?>> post(
    String path,
    Map<String, Object?> payload,
  ) async {
    requests.add((path, Map<String, Object?>.from(payload)));
    if (path.endsWith('/activate')) return activation;
    if (path.endsWith('/validate')) return validation;
    throw StateError('Unexpected route: $path');
  }
}

void main() {
  test(
    'module entitlements preserve legacy access and restrict explicit modules',
    () {
      const legacy = LicenseCheckResult(status: LicenseStatus.active);
      expect(legacy.hasModuleEntitlements, isFalse);
      expect(legacy.allowsModule('pos'), isTrue);

      const restricted = LicenseCheckResult(
        status: LicenseStatus.active,
        features: ['lectura.sync', 'module.pos'],
      );
      expect(restricted.allowsModule('pos'), isTrue);
      expect(restricted.allowsModule('inventory'), isFalse);
    },
  );

  late MemoryLicenseStore store;
  late FakeLicenseTransport transport;
  late DateTime currentTime;
  late LicenseClient client;

  setUp(() async {
    store = MemoryLicenseStore();
    transport = FakeLicenseTransport();
    currentTime = DateTime.utc(2026, 12, 1, 0, 1);
    await store.write('eshok.license.installation_id.v1', _installationId);
    client = LicenseClient(
      baseUrl: 'http://127.0.0.1:8787',
      productCode: 'eshokfix',
      trustedPublicKey: _publicKey,
      store: store,
      transport: transport,
      clock: () => currentTime,
    );
  });

  tearDown(() {
    client.close();
  });

  test(
    'activates and verifies the exact Python Ed25519 document contract',
    () async {
      final result = await client.activate(
        licenseId: _licenseId,
        activationCode: _activationCode,
        deviceLabel: 'Android de pruebas',
      );

      expect(result.status, LicenseStatus.active);
      expect(result.canUse, isTrue);
      expect(result.subject, 'Técnico Pérez');
      expect(result.permissions, ['use', 'updates']);
      expect(result.offlineValidUntil, DateTime.utc(2026, 12, 8));

      final request = transport.requests.single;
      expect(request.$1, '/api/v1/licenses/$_licenseId/activate');
      expect(request.$2['activation_code'], _activationCode);
      expect(request.$2['installation_id'], _installationId);

      final saved = store.values.values.join('\n');
      expect(saved, contains(_activationToken));
      expect(saved, isNot(contains(_activationCode)));
    },
  );

  test(
    'keeps one stable installation ID and completes online validation',
    () async {
      final firstId = await client.getOrCreateInstallationId();
      final secondId = await client.getOrCreateInstallationId();
      expect(firstId, _installationId);
      expect(secondId, firstId);

      await client.activate(
        licenseId: _licenseId,
        activationCode: _activationCode,
      );
      final online = await client.validateOnline();
      expect(online.status, LicenseStatus.active);
      expect(
        transport.requests.last.$1,
        '/api/v1/licenses/$_licenseId/validate',
      );
      expect(transport.requests.last.$2['activation_token'], _activationToken);

      final offline = await client.checkLocal();
      expect(offline.status, LicenseStatus.active);
      expect(offline.canUse, isTrue);
    },
  );

  test('allows offline use only until the signed grace deadline', () async {
    await client.activate(
      licenseId: _licenseId,
      activationCode: _activationCode,
    );

    currentTime = DateTime.utc(2026, 12, 8, 0, 0, 1);
    final result = await client.checkLocal();

    expect(result.status, LicenseStatus.offlineExpired);
    expect(result.canUse, isFalse);
  });

  test(
    'rejects a local clock rollback after a later successful check',
    () async {
      await client.activate(
        licenseId: _licenseId,
        activationCode: _activationCode,
      );

      currentTime = DateTime.utc(2026, 12, 1, 12);
      expect((await client.checkLocal()).status, LicenseStatus.active);

      currentTime = DateTime.utc(2026, 12, 1, 11);
      final result = await client.checkLocal();
      expect(result.status, LicenseStatus.clockRollback);
      expect(result.canUse, isFalse);
    },
  );

  test('fails closed if the cached signed license is modified', () async {
    await client.activate(
      licenseId: _licenseId,
      activationCode: _activationCode,
    );

    const stateKey = 'eshok.license.state.v1';
    final decoded = jsonDecode(store.values[stateKey]!) as Map<String, dynamic>;
    final document = decoded['license_document'] as Map<String, dynamic>;
    document['subject'] = 'Titular manipulado';
    store.values[stateKey] = jsonEncode(decoded);

    final result = await client.checkLocal();
    expect(result.status, LicenseStatus.invalid);
    expect(result.canUse, isFalse);
  });

  test(
    'rejects a server that presents a key other than the pinned key',
    () async {
      client.close();
      client = LicenseClient(
        baseUrl: 'http://127.0.0.1:8787',
        productCode: 'eshokfix',
        trustedPublicKey: base64.encode(List<int>.filled(32, 0)),
        store: store,
        transport: transport,
        clock: () => currentTime,
      );

      await expectLater(
        client.activate(licenseId: _licenseId, activationCode: _activationCode),
        throwsA(
          isA<LicenseClientException>().having(
            (error) => error.code,
            'code',
            'UNTRUSTED_SIGNING_KEY',
          ),
        ),
      );
    },
  );

  test('refuses remote HTTP and accepts HTTPS or loopback HTTP', () {
    expect(
      () => IoLicenseTransport('http://192.168.1.20:8787'),
      throwsArgumentError,
    );

    final local = IoLicenseTransport('http://127.0.0.1:8787');
    local.close();

    final secure = IoLicenseTransport('https://licenses.example.test');
    secure.close();
  });

  test(
    'rejects invalid activation input before making a network request',
    () async {
      await expectLater(
        client.activate(licenseId: _licenseId, activationCode: 'too-short'),
        throwsA(
          isA<LicenseClientException>().having(
            (error) => error.code,
            'code',
            'INVALID_ACTIVATION_INPUT',
          ),
        ),
      );
      expect(transport.requests, isEmpty);
    },
  );

  test('rejects an invalid validation receipt signature', () async {
    transport.activation = _activationResponse()
      ..['receipt_signature'] = 'not-a-valid-ed25519-signature';

    await expectLater(
      client.activate(licenseId: _licenseId, activationCode: _activationCode),
      throwsA(
        isA<LicenseClientException>().having(
          (error) => error.code,
          'code',
          'INVALID_RECEIPT_SIGNATURE',
        ),
      ),
    );
  });

  test('rejects a device clock outside the server tolerance', () async {
    currentTime = DateTime.utc(2026, 12, 1, 0, 20);

    await expectLater(
      client.activate(licenseId: _licenseId, activationCode: _activationCode),
      throwsA(
        isA<LicenseClientException>().having(
          (error) => error.code,
          'code',
          'CLOCK_SKEW',
        ),
      ),
    );
  });

  test('reports license expiration from the signed document offline', () async {
    await client.activate(
      licenseId: _licenseId,
      activationCode: _activationCode,
    );

    currentTime = DateTime.utc(2028, 1, 1);
    final result = await client.checkLocal();

    expect(result.status, LicenseStatus.expired);
    expect(result.canUse, isFalse);
  });

  test('persists server revocation and denies later offline checks', () async {
    await client.activate(
      licenseId: _licenseId,
      activationCode: _activationCode,
    );
    transport.validation = {
      'valid': false,
      'status': 'revoked',
      'license_id': _licenseId,
    };

    final online = await client.validateOnline();
    expect(online.status, LicenseStatus.revoked);

    final offline = await client.checkLocal();
    expect(offline.status, LicenseStatus.revoked);
    expect(offline.canUse, isFalse);
  });

  test('rejects missing required product permissions', () async {
    client.close();
    client = LicenseClient(
      baseUrl: 'http://127.0.0.1:8787',
      productCode: 'eshokfix',
      trustedPublicKey: _publicKey,
      store: store,
      transport: transport,
      clock: () => currentTime,
      requiredPermissions: const {'use', 'remote_admin'},
    );

    await expectLater(
      client.activate(licenseId: _licenseId, activationCode: _activationCode),
      throwsA(
        isA<LicenseClientException>().having(
          (error) => error.code,
          'code',
          'MISSING_PERMISSION',
        ),
      ),
    );
  });
}
