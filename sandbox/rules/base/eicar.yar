rule EICAR_Test_File
{
    meta:
        severity = "high"
        description = "EICAR antivirus test string"
        author = "safegate"

    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        $e
}
