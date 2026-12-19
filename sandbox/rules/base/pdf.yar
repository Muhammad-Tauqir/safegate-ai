rule PDF_JavaScript_Marker
{
    meta:
        severity = "high"
        description = "PDF contains JavaScript"
        author = "safegate"

    strings:
        $js = "/JavaScript"
        $jsa = "/JS"

    condition:
        uint32(0) == 0x46445025 and any of them
}
