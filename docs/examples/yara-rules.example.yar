/*
 * Example community-compatible YARA rules for soar-agent (--static-rules).
 * Load either a single .yar/.yara/.json file or an entire rules directory.
 */

rule Suspicious_PHP_Webshell_Eval
{
    meta:
        description = "Detects PHP webshell combining eval with base64_decode or system input"
        severity = "high"
        mitre_id = "T1505.003"
        rule_id = "100027"
        extensions = ".php,.phtml,.php5"
    strings:
        $a = "eval(" nocase
        $b = "base64_decode(" nocase
        $c = "$_POST[" nocase
        $d = "$_REQUEST[" nocase
    condition:
        2 of them
}

rule CobaltStrike_Reflective_DLL_Marker
{
    meta:
        description = "Detects PE binary containing ReflectiveLoader export and beacon strings"
        severity = "critical"
        mitre_id = "T1055"
        rule_id = "100028"
    strings:
        $mz = { 4D 5A }
        $loader = "ReflectiveLoader" ascii
        $beacon = "beacon.dll" ascii nocase
    condition:
        all of them
}
