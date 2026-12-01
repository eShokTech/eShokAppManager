import 'dart:io';

import 'package:eshok_license_client/eshok_license_client.dart';

class _EphemeralStore implements LicenseKeyValueStore {
  final Map<String, String> _values = {};

  @override
  Future<String?> read(String key) async => _values[key];

  @override
  Future<void> write(String key, String value) async {
    _values[key] = value;
  }

  @override
  Future<void> delete(String key) async {
    _values.remove(key);
  }
}

void _requireActive(LicenseCheckResult result, String step) {
  if (!result.canUse) {
    stderr.writeln(
      '$step failed: ${result.status.name} (${result.message ?? "no detail"})',
    );
    exitCode = 1;
  } else {
    stdout.writeln('$step: ${result.status.name}');
  }
}

Future<void> main() async {
  final environment = Platform.environment;
  final baseUrl =
      environment['ESHOK_LICENSE_SERVER'] ?? 'http://127.0.0.1:8787';
  final productCode = environment['ESHOK_LICENSE_PRODUCT'];
  final publicKey = environment['ESHOK_LICENSE_PUBLIC_KEY'];
  final licenseId = environment['ESHOK_LICENSE_ID'];
  final activationCode = environment['ESHOK_LICENSE_CODE'];

  final missing = <String>[
    if (productCode == null || productCode.trim().isEmpty)
      'ESHOK_LICENSE_PRODUCT',
    if (publicKey == null || publicKey.trim().isEmpty)
      'ESHOK_LICENSE_PUBLIC_KEY',
    if (licenseId == null || licenseId.trim().isEmpty) 'ESHOK_LICENSE_ID',
    if (activationCode == null || activationCode.trim().isEmpty)
      'ESHOK_LICENSE_CODE',
  ];
  if (missing.isNotEmpty) {
    stderr.writeln(
      'Missing required environment variables: ${missing.join(", ")}',
    );
    exitCode = 64;
    return;
  }

  final client = LicenseClient(
    baseUrl: baseUrl,
    productCode: productCode!,
    trustedPublicKey: publicKey!,
    store: _EphemeralStore(),
    requiredPermissions: const {'use'},
  );

  try {
    final activated = await client.activate(
      licenseId: licenseId!,
      activationCode: activationCode!,
      deviceLabel: 'eShok App Manager SDK smoke test',
    );
    _requireActive(activated, 'Activation');

    if (exitCode != 0) return;

    final online = await client.validateOnline();
    _requireActive(online, 'Online validation');

    if (exitCode != 0) return;

    final offline = await client.checkLocal();
    _requireActive(offline, 'Offline cache verification');

    if (exitCode == 0) {
      stdout.writeln(
        'License cycle verified. Offline deadline: ${offline.offlineValidUntil?.toIso8601String() ?? "not supplied"}.',
      );
    }
  } on LicenseClientException catch (error) {
    stderr.writeln('License SDK error: ${error.code}: ${error.message}');
    exitCode = 1;
  } finally {
    client.close();
  }
}
