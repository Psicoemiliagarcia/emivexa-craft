import 'package:flutter_test/flutter_test.dart';
import 'package:craft_profit/main.dart';
import 'package:craft_profit/secure_backup.dart';
void main(){test('invalid backup metadata',(){expect(()=>validateBackup('{}'),throwsFormatException);});test('encrypted backup round trip and wrong password',() async {final raw=await SecureBackup.encrypt('private test','Password123456');expect(raw, isNot(contains('private test')));expect(await SecureBackup.decrypt(raw,'Password123456'),'private test');await expectLater(SecureBackup.decrypt(raw,'WrongPassword123'),throwsA(anything));});}
