import 'dart:convert';
import 'dart:math';
import 'package:cryptography/cryptography.dart';

class SecureBackup {
  static final _cipher = AesGcm.with256bits();
  static final _kdf = Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 600000, bits: 256);
  static Future<String> encrypt(String data, String password) async {
    if (password.length < 12 || password.length > 256) throw const FormatException('Password length');
    final salt = List<int>.generate(16, (_) => Random.secure().nextInt(256));
    final key = await _kdf.deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);
    final box = await _cipher.encrypt(utf8.encode(data), secretKey: key);
    return jsonEncode({'format':'craft-encrypted-v1','salt':base64Encode(salt),'nonce':base64Encode(box.nonce),'data':base64Encode(box.cipherText),'mac':base64Encode(box.mac.bytes)});
  }
  static Future<String> decrypt(String raw, String password) async {
    if (raw.length > 7000000 || password.length > 256) throw const FormatException('Size');
    final m = jsonDecode(raw) as Map<String,dynamic>;
    if (m['format'] != 'craft-encrypted-v1') throw const FormatException('Format');
    final salt = base64Decode(m['salt'] as String);
    final nonce = base64Decode(m['nonce'] as String);
    final mac = base64Decode(m['mac'] as String);
    if (salt.length != 16 || nonce.length != 12 || mac.length != 16) throw const FormatException('Parameters');
    final key = await _kdf.deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);
    return utf8.decode(await _cipher.decrypt(SecretBox(base64Decode(m['data'] as String), nonce: nonce, mac: Mac(mac)), secretKey: key));
  }
}
