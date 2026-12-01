import 'dart:collection';
import 'dart:convert';

/// Matches Python json.dumps(ensure_ascii=False, sort_keys=True,
/// separators=(',', ':')) used by the eShok App Manager authority.
String canonicalLicenseJson(Map<String, Object?> document) {
  return jsonEncode(_sortJsonValue(document));
}

Object? _sortJsonValue(Object? value) {
  if (value is Map) {
    final sorted = SplayTreeMap<String, Object?>();
    for (final entry in value.entries) {
      if (entry.key is! String) {
        throw const FormatException('JSON document keys must be strings.');
      }
      sorted[entry.key as String] = _sortJsonValue(entry.value);
    }
    return sorted;
  }
  if (value is List) {
    return value.map(_sortJsonValue).toList(growable: false);
  }
  if (value is double && !value.isFinite) {
    throw const FormatException('JSON numbers must be finite.');
  }
  if (value == null || value is String || value is num || value is bool) {
    return value;
  }
  throw FormatException('Unsupported JSON value: ${value.runtimeType}.');
}
