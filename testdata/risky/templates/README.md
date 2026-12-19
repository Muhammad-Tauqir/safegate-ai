# Hand-made templates

Python can't reliably write the VBA part of a Word file, so these two samples are made
once in Word and committed here. `scripts/build_testdata.py` copies nothing from this
folder; it checks the files with olevba and lists them in `testdata/expected.json`.

Both macros only show a message box. Neither runs a program or touches the network.

Both files were made through Word automation. Their author fields were then set to
`SafeGate test data`, and a test fails if a real name ever shows up there.

## How to make one again

1. Word → **Blank document**. Type one line, for example
   `SafeGate test sample: harmless, made to test macro detection.`
2. **Alt+F11** opens the VBA editor. In the Project pane, select **Project (Document1)**,
   not `Normal`, so the macro is saved in this file and not in your Word template.
3. **Insert → Module**, paste the code below, close the VBA editor.
4. Remove your name from the file: **File → Info → Check for Issues → Inspect Document**,
   tick only **Document Properties and Personal Information**, click **Inspect**, then
   **Remove All**. Leave "Macros" unticked, or Word removes the macro too.
5. **File → Save As → Word Macro-Enabled Document (\*.docm)** into this folder with the
   exact name below.
6. Check it: from the repo root run the build in the sandbox image (see the top of
   `scripts/build_testdata.py`). All 16 samples should pass.

## `macro_autoopen.docm` → VBA_AUTOEXEC

```vba
Sub AutoOpen()
    MsgBox "SafeGate test sample: this macro only shows this message."
End Sub
```

## `macro_shell_keyword.docm` → VBA_SUSPICIOUS_KEYWORD

No auto-run sub: the word `Shell` appears only in a comment and inside a message string,
and nothing calls it.

```vba
' SafeGate test sample. The word Shell appears only in this comment and in the message below.
Sub ShowNote()
    MsgBox "SafeGate test: the word Shell here is only text. Nothing is run."
End Sub
```
