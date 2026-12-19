rule Office_AutoOpen_Macro
{
    meta:
        severity = "high"
        description = "Macro that runs automatically on open"
        author = "safegate"

    strings:
        $a1 = "AutoOpen" nocase
        $a2 = "Document_Open" nocase
        $a3 = "Workbook_Open" nocase

    condition:
        any of them
}
