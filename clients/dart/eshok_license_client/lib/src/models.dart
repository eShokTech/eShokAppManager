enum LicenseStatus {
  unactivated,
  active,
  pending,
  expired,
  revoked,
  suspended,
  offlineExpired,
  clockRollback,
  invalid,
}

class LicenseCheckResult {
  const LicenseCheckResult({
    required this.status,
    this.licenseId,
    this.productCode,
    this.subject,
    this.permissions = const [],
    this.offlineValidUntil,
    this.message,
    this.licenseMode,
    this.profileName,
    this.maxBranches,
    this.maxDevicesTotal,
    this.maxDevicesPerBranch,
    this.features = const [],
  });

  final LicenseStatus status;
  final String? licenseId;
  final String? productCode;
  final String? subject;
  final List<String> permissions;
  final DateTime? offlineValidUntil;
  final String? message;
  final String? licenseMode;
  final String? profileName;
  final int? maxBranches;
  final int? maxDevicesTotal;
  final int? maxDevicesPerBranch;
  final List<String> features;

  bool get canUse => status == LicenseStatus.active;

  /// Older licenses without explicit module entitlements remain unrestricted.
  bool get hasModuleEntitlements =>
      features.any((feature) => feature.startsWith('module.'));

  /// Module checks are enforced only when the signed lease declares modules.
  bool allowsModule(String module) =>
      !hasModuleEntitlements || features.contains('module.$module');
}

class LicenseClientException implements Exception {
  const LicenseClientException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'LicenseClientException($code): $message';
}

/// Secure key-value storage supplied by the host application.
///
/// Store license tokens and cached signed documents using Android Keystore
/// or Keychain backed storage. Do not use a plain-text preferences file.
abstract interface class LicenseKeyValueStore {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> delete(String key);
}

/// Minimal transport contract so the licensing logic can be tested without
/// opening network access or changing the App Manager's loopback-only API.
abstract interface class LicenseTransport {
  Future<Map<String, Object?>> post(String path, Map<String, Object?> payload);
}
