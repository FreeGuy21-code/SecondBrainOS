import os
import json
import zipfile
import tarfile
from pathlib import Path

# All processing is 100% local — no data ever leaves your machine

READABLE_TYPES = {
    # Documents
    ".pdf":  "pdf",
    ".docx": "docx",
    ".xlsx": "xlsx",
    ".pptx": "pptx",
    ".txt":  "text",
    ".csv":  "text",
    ".md":   "text",
    # Archives
    ".zip":  "archive",
    ".rar":  "archive",
    ".7z":   "archive",
    ".tar":  "archive",
    ".gz":   "archive",
    # Images
    ".png":  "image",
    ".jpg":  "image",
    ".jpeg": "image",
    ".gif":  "image",
    ".bmp":  "image",
    ".webp": "image",
    # Code/Scripts
    ".py":   "text",
    ".js":   "text",
    ".ts":   "text",
    ".sh":   "text",
    ".bat":  "text",
    ".ps1":  "text",
    ".rb":   "text",
    ".php":  "text",
    # Executables
    ".exe":  "binary",
    ".dll":  "binary",
    ".msi":  "binary",
}

class ContentScanner:
    """
    Reads inside every file type and extracts content for AI analysis.
    Everything runs locally. Zero data transmission.
    """

    def extract_content(self, file_path: str) -> dict:
        ext      = Path(file_path).suffix.lower()
        filetype = READABLE_TYPES.get(ext, "unknown")

        result = {
            "file_path": file_path,
            "file_type": filetype,
            "extension": ext,
            "size_kb":   self._get_size(file_path),
            "content":   "",
            "metadata":  {},
            "links":     [],
            "embedded":  [],
            "warnings":  [],
        }

        try:
            if filetype == "pdf":
                result = {**result, **self._scan_pdf(file_path)}
            elif filetype == "docx":
                result = {**result, **self._scan_docx(file_path)}
            elif filetype == "xlsx":
                result = {**result, **self._scan_xlsx(file_path)}
            elif filetype == "pptx":
                result = {**result, **self._scan_pptx(file_path)}
            elif filetype == "archive":
                result = {**result, **self._scan_archive(file_path)}
            elif filetype == "image":
                result = {**result, **self._scan_image(file_path)}
            elif filetype == "binary":
                result = {**result, **self._scan_binary(file_path)}
            elif filetype == "text":
                result = {**result, **self._scan_text(file_path)}
        except Exception as e:
            result["warnings"].append(f"Scan error: {str(e)}")

        return result

    def _get_size(self, path: str) -> float:
        try:
            return round(os.path.getsize(path) / 1024, 2)
        except Exception:
            return 0.0

    def _scan_pdf(self, path: str) -> dict:
        import fitz  # pymupdf
        content  = []
        links    = []
        warnings = []
        metadata = {}

        try:
            doc      = fitz.open(path)
            metadata = doc.metadata or {}

            for page_num, page in enumerate(doc):
                # Extract text
                text = page.get_text()
                if text.strip():
                    content.append(text[:2000])

                # Extract links
                for link in page.get_links():
                    uri = link.get("uri", "")
                    if uri:
                        links.append(uri)

                # Check for JavaScript
                if "/JS" in page.get_text("rawdict"):
                    warnings.append(f"JavaScript detected on page {page_num + 1}")

            # Check for embedded files
            embedded = []
            for i in range(doc.embfile_count()):
                info = doc.embfile_info(i)
                embedded.append(info.get("filename", "unknown"))
                warnings.append(f"Embedded file: {info.get('filename', 'unknown')}")

            doc.close()

        except Exception as e:
            warnings.append(f"PDF read error: {e}")

        return {
            "content":  "\n".join(content)[:5000],
            "links":    links,
            "metadata": metadata,
            "embedded": embedded if "embedded" in dir() else [],
            "warnings": warnings,
        }

    def _scan_docx(self, path: str) -> dict:
        from docx import Document
        content  = []
        links    = []
        warnings = []

        try:
            doc = Document(path)

            # Extract paragraphs
            for para in doc.paragraphs:
                if para.text.strip():
                    content.append(para.text)

            # Extract hyperlinks
            for rel in doc.part.rels.values():
                if "hyperlink" in rel.reltype:
                    links.append(rel._target)

            # Check for macros
            if doc.part.rels:
                for rel in doc.part.rels.values():
                    if "macro" in rel.reltype.lower() or "vba" in rel.reltype.lower():
                        warnings.append("Macro/VBA content detected — potential risk")

        except Exception as e:
            warnings.append(f"DOCX read error: {e}")

        return {
            "content":  "\n".join(content)[:5000],
            "links":    links,
            "warnings": warnings,
        }

    def _scan_xlsx(self, path: str) -> dict:
        import openpyxl
        content  = []
        links    = []
        warnings = []

        try:
            wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
            for sheet in wb.sheetnames[:3]:
                ws = wb[sheet]
                for row in ws.iter_rows(max_row=50, values_only=True):
                    row_text = " ".join(str(c) for c in row if c is not None)
                    if row_text.strip():
                        content.append(row_text)

            # Check for macros
            if path.endswith(".xlsm"):
                warnings.append("Macro-enabled spreadsheet (.xlsm) — macros can execute code")

        except Exception as e:
            warnings.append(f"XLSX read error: {e}")

        return {
            "content":  "\n".join(content)[:3000],
            "links":    links,
            "warnings": warnings,
        }

    def _scan_pptx(self, path: str) -> dict:
        from pptx import Presentation
        content  = []
        links    = []
        warnings = []

        try:
            prs = Presentation(path)
            for slide in prs.slides:
                for shape in slide.shapes:
                    if hasattr(shape, "text") and shape.text.strip():
                        content.append(shape.text)

                    # Extract hyperlinks
                    if shape.has_text_frame:
                        for para in shape.text_frame.paragraphs:
                            for run in para.runs:
                                if run.hyperlink and run.hyperlink.address:
                                    links.append(run.hyperlink.address)

        except Exception as e:
            warnings.append(f"PPTX read error: {e}")

        return {
            "content":  "\n".join(content)[:5000],
            "links":    links,
            "warnings": warnings,
        }

    def _scan_archive(self, path: str) -> dict:
        content  = []
        warnings = []
        embedded = []

        try:
            ext = Path(path).suffix.lower()

            if ext == ".zip":
                with zipfile.ZipFile(path, "r") as z:
                    for name in z.namelist():
                        embedded.append(name)
                        # Flag dangerous extensions inside zip
                        inner_ext = Path(name).suffix.lower()
                        if inner_ext in {".exe", ".bat", ".ps1", ".vbs", ".dll"}:
                            warnings.append(f"Dangerous file inside archive: {name}")
                        # Check for path traversal
                        if ".." in name:
                            warnings.append(f"Path traversal attempt: {name}")

            elif ext in {".tar", ".gz"}:
                with tarfile.open(path, "r:*") as t:
                    for member in t.getmembers():
                        embedded.append(member.name)
                        inner_ext = Path(member.name).suffix.lower()
                        if inner_ext in {".exe", ".bat", ".ps1", ".sh"}:
                            warnings.append(f"Dangerous file inside archive: {member.name}")

            elif ext == ".7z":
                import py7zr
                with py7zr.SevenZipFile(path, mode="r") as z:
                    for name in z.getnames():
                        embedded.append(name)
                        inner_ext = Path(name).suffix.lower()
                        if inner_ext in {".exe", ".bat", ".ps1"}:
                            warnings.append(f"Dangerous file inside archive: {name}")

        except Exception as e:
            warnings.append(f"Archive read error: {e}")

        return {
            "content":  f"Archive contains {len(embedded)} files:\n" + "\n".join(embedded[:20]),
            "embedded": embedded,
            "warnings": warnings,
        }

    def _scan_image(self, path: str) -> dict:
        warnings = []
        metadata = {}

        try:
            from PIL import Image
            from PIL.ExifTags import TAGS

            img  = Image.open(path)
            info = img.info or {}

            # Check for steganography indicators
            if img.mode in ["RGB", "RGBA"]:
                width, height = img.size
                if width * height > 10_000_000:
                    warnings.append("Very large image — could contain hidden data")

            # Extract EXIF metadata
            if hasattr(img, "_getexif") and img._getexif():
                exif = img._getexif()
                if exif:
                    for tag_id, value in exif.items():
                        tag = TAGS.get(tag_id, tag_id)
                        if tag in ["GPSInfo", "Make", "Model", "Software"]:
                            metadata[str(tag)] = str(value)

            # Check for embedded text in PNG
            if path.lower().endswith(".png") and "parameters" in info:
                warnings.append("PNG contains embedded text parameters")

            img.close()

        except Exception as e:
            warnings.append(f"Image read error: {e}")

        return {
            "content":  f"Image file. Metadata: {json.dumps(metadata)}",
            "metadata": metadata,
            "warnings": warnings,
        }

    def _scan_binary(self, path: str) -> dict:
        warnings = []
        content  = ""

        try:
            with open(path, "rb") as f:
                raw = f.read(4096)

            # Extract readable strings
            strings = []
            current = ""
            for byte in raw:
                char = chr(byte)
                if char.isprintable() and char != " ":
                    current += char
                else:
                    if len(current) >= 5:
                        strings.append(current)
                    current = ""

            content = "\n".join(strings[:100])

            # Check for suspicious strings
            suspicious = [
                "CreateRemoteThread", "VirtualAlloc", "WriteProcessMemory",
                "ShellExecute", "WinExec", "URLDownloadToFile",
                "socket", "connect", "WSAStartup",
                "registry", "RegSetValue", "autorun"
            ]
            found = [s for s in suspicious if s.lower() in content.lower()]
            if found:
                warnings.append(f"Suspicious API calls found: {', '.join(found)}")

        except Exception as e:
            warnings.append(f"Binary read error: {e}")

        return {
            "content":  content[:3000],
            "warnings": warnings,
        }

    def _scan_text(self, path: str) -> dict:
        warnings = []
        content  = ""
        links    = []

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(5000)

            # Extract URLs
            import re
            urls = re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', content)
            links = urls[:20]

            # Check for suspicious patterns
            suspicious = [
                r"exec\(base64",
                r"eval\(.*decode",
                r"socket.*connect",
                r"subprocess.*shell.*True",
            ]
            for pattern in suspicious:
                if re.search(pattern, content, re.IGNORECASE):
                    warnings.append(f"Suspicious pattern: {pattern}")

        except Exception as e:
            warnings.append(f"Text read error: {e}")

        return {
            "content":  content,
            "links":    links,
            "warnings": warnings,
        }