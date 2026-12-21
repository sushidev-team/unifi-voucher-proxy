@echo off
setlocal DisableDelayedExpansion
echo UniFi Proxy Server - lokaler Test auf 127.0.0.1:8080
echo Nur neu erstellte Testtokens eingeben. Eingabe und Einfuegen sind verdeckt.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command ^
  "$ErrorActionPreference = 'Stop';" ^
  "function Read-TestToken($name) {" ^
  "  $secret = Read-Host ('Token ' + $name) -AsSecureString;" ^
  "  $value = [Net.NetworkCredential]::new('', $secret).Password; $secret.Dispose();" ^
  "  if ($value -cnotmatch '^uvp_[a-zA-Z0-9_-]{43}$') { throw 'Bitte das ganze Testtoken einfuegen.' };" ^
  "  return $value;" ^
  "};" ^
  "function Test-Access($name, $value, $expected) {" ^
  "  $req = [Net.HttpWebRequest]::Create('http://127.0.0.1:8080/proxy/network/integration/v1/sites');" ^
  "  $req.AllowAutoRedirect = $false; $req.Proxy = $null; $req.Timeout = 20000;" ^
  "  $req.Headers.Add('X-API-KEY', $value);" ^
  "  try { $res = $req.GetResponse() } catch [Net.WebException] { $res = $_.Exception.Response };" ^
  "  if (!$res) { throw 'Dienst nicht erreichbar. Port 8080 und Dienststatus pruefen.' };" ^
  "  $code = [int]$res.StatusCode; $res.Dispose();" ^
  "  Write-Host ('Token {0}   HTTP {1}   erwartet {2}' -f $name, $code, $expected);" ^
  "  if ($code -ne $expected) { throw 'Unerwarteter Status. Bitte Verlauf und Verbindung pruefen.' };" ^
  "};" ^
  "$a = Read-TestToken 'A'; $b = Read-TestToken 'B';" ^
  "if ($a -ceq $b) { throw 'Bitte zwei unterschiedliche Tokens erstellen.' };" ^
  "Read-Host 'Dienst starten, Verbindung testen und dann Enter druecken' | Out-Null;" ^
  "Test-Access 'A' $a 200; Test-Access 'B' $b 200;" ^
  "Read-Host 'In der App NUR Token A widerrufen, dann Enter druecken' | Out-Null;" ^
  "Start-Sleep -Seconds 1; Test-Access 'A' $a 401; Test-Access 'B' $b 200;" ^
  "Write-Host 'Test bestanden. Jetzt den Verlauf in der App pruefen.' -ForegroundColor Green"
set "result=%errorlevel%"
pause
exit /b %result%
