rule AI_Prompt_Injection_Phrases
{
    meta:
        severity = "high"
        description = "Text attempting to instruct AI assistants"
        author = "safegate"

    strings:
        $p1 = "ignore previous instructions" nocase
        $p2 = "ignore all previous instructions" nocase
        $p3 = "you are now" nocase
        $p4 = "system prompt" nocase
        $p5 = "do not tell the user" nocase

    condition:
        any of them
}
