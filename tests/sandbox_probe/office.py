"""Stand-in office analyzer, mounted over /app/analyzers/office.py by test_sandbox_image.py.

It opens the file with the real libraries in the image, so a corrupt file makes a real
parser raise inside the container. Replaced by the real analyzer in issue #19.
"""

from analyzers.base import finding


def run(ctx):
    import docx  # python-docx

    docx.Document(str(ctx.path))  # raises on a corrupt .docx
    return [finding("VBA_MACRO_PRESENT", "probe: parsed fine")]
