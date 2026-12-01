import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'models.dart';

/// HTTPS transport for production clients.
///
/// Plain HTTP is accepted only for loopback development/testing. Remote
/// addresses require HTTPS with normal platform certificate validation.
class IoLicenseTransport implements LicenseTransport {
  IoLicenseTransport(
    String baseUrl, {
    Duration timeout = const Duration(seconds: 8),
    HttpClient? httpClient,
  }) : _baseUri = _validatedBaseUri(baseUrl),
       _timeout = timeout,
       _httpClient = httpClient ?? HttpClient() {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(
        timeout,
        'timeout',
        'Must be greater than zero.',
      );
    }
  }

  final Uri _baseUri;
  final Duration _timeout;
  final HttpClient _httpClient;

  static Uri _validatedBaseUri(String baseUrl) {
    final uri = Uri.tryParse(baseUrl);
    if (uri == null ||
        !uri.hasAuthority ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        (uri.path.isNotEmpty && uri.path != '/') ||
        uri.hasQuery ||
        uri.hasFragment) {
      throw ArgumentError('The license server URL is invalid.');
    }

    final host = uri.host.toLowerCase();
    final address = InternetAddress.tryParse(host);
    final isLoopback = host == 'localhost' || (address?.isLoopback ?? false);
    final isSecureRemote = uri.scheme == 'https';
    final isLocalHttp = uri.scheme == 'http' && isLoopback;

    if (!isSecureRemote && !isLocalHttp) {
      throw ArgumentError(
        'Remote license servers must use HTTPS. HTTP is allowed only on loopback.',
      );
    }
    if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) {
      throw ArgumentError('The license server port is invalid.');
    }
    return uri.replace(path: '').replace(query: null, fragment: null);
  }

  @override
  Future<Map<String, Object?>> post(
    String path,
    Map<String, Object?> payload,
  ) async {
    if (!path.startsWith('/api/v1/licenses/') || path.contains('..')) {
      throw const LicenseClientException(
        'INVALID_ROUTE',
        'The requested license route is not allowed.',
      );
    }

    final uri = _baseUri.resolve(path);
    try {
      final request = await _httpClient.postUrl(uri).timeout(_timeout);
      request.followRedirects = false;
      request.headers.contentType = ContentType.json;
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      request.write(jsonEncode(payload));

      final response = await request.close().timeout(_timeout);
      if (response.statusCode >= 300 && response.statusCode < 400) {
        throw const LicenseClientException(
          'UNSAFE_REDIRECT',
          'The license server returned a redirect. The request was not forwarded.',
        );
      }

      final body = await utf8.decoder.bind(response).join().timeout(_timeout);
      if (body.length > 1024 * 1024) {
        throw const LicenseClientException(
          'RESPONSE_TOO_LARGE',
          'The license server response exceeded the allowed size.',
        );
      }

      Object? decoded;
      if (body.trim().isNotEmpty) {
        decoded = jsonDecode(body);
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw _httpException(response.statusCode, decoded);
      }
      if (decoded is! Map) {
        throw const LicenseClientException(
          'INVALID_RESPONSE',
          'The license server returned an invalid response.',
        );
      }
      return decoded.map((key, value) => MapEntry(key.toString(), value));
    } on LicenseClientException {
      rethrow;
    } on TimeoutException {
      throw const LicenseClientException(
        'NETWORK_TIMEOUT',
        'The license server did not respond before the timeout.',
      );
    } on SocketException {
      throw const LicenseClientException(
        'NETWORK_UNAVAILABLE',
        'The license server could not be reached.',
      );
    } on HttpException {
      throw const LicenseClientException(
        'NETWORK_ERROR',
        'The secure connection to the license server failed.',
      );
    } on FormatException {
      throw const LicenseClientException(
        'INVALID_RESPONSE',
        'The license server returned malformed JSON.',
      );
    }
  }

  LicenseClientException _httpException(int statusCode, Object? body) {
    if (body is Map) {
      final detail = body['detail'];
      if (detail is Map) {
        final code = detail['code'];
        final message = detail['message'];
        if (code is String && message is String) {
          return LicenseClientException(code, message);
        }
      }
      if (detail is String && detail.trim().isNotEmpty) {
        return LicenseClientException('HTTP_$statusCode', detail);
      }
    }
    return LicenseClientException(
      'HTTP_$statusCode',
      'The license server rejected the request (HTTP $statusCode).',
    );
  }

  void close() {
    _httpClient.close(force: true);
  }
}
