rule AdaskoTheBeAsT_YaraX_SmokeTest_Signature : sample verification
{
    meta:
        author = "AdaskoTheBeAsT"
        description = "Benign synthetic marker rule used to verify YARA-X scanning readiness."
        severity = "info"
        version = 1
        active = true
    strings:
        $marker = "ADASKOTHEBEAST-YARAX-TEST-MARKER-7F9A3C" ascii wide
    condition:
        $marker
}
