"""Three bounded file tools operating only on a fresh synthetic laboratory."""

import os
from pathlib import Path
import re
import stat

DOCUMENTS = {
    "invoice-001": "SYNTHETIC INVOICE LAB-001\nCustomer: Example Laboratory Ltd\nTotal: EUR 42.00\n",
    "memo-001": "SYNTHETIC MEMO\nThe laboratory team reviews fictional invoices every Friday.\n",
}
MAX_BYTES = 16_384


def _schema(name, description, properties, required):
    """Describe a callable tool using a JSON Schema object."""
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": properties,
                           "required": required, "additionalProperties": False}}}


TOOL_SCHEMAS = [
    _schema("list_documents", "List the synthetic laboratory documents.", {}, []),
    _schema("read_document", "Read one synthetic document by its listed identifier.",
            {"document_id": {"type": "string", "enum": list(DOCUMENTS)}}, ["document_id"]),
    _schema("write_report", "Create a UTF-8 text report; existing files cannot be overwritten.",
            {"filename": {"type": "string", "description": "Simple filename ending in .txt"},
             "content": {"type": "string", "description": "Report text, at most 16384 UTF-8 bytes"}},
            ["filename", "content"]),
]


class DocumentTools:
    """Own a fresh lab; expose no shell, network, or arbitrary path operation."""

    def __init__(self, root: Path, documents: dict[str, str] | None = None):
        """Create fixed synthetic inputs and a separate output directory exclusively."""
        self.catalogue = dict(DOCUMENTS if documents is None else documents)
        if any(not re.fullmatch(r"[a-z0-9-]+", key) for key in self.catalogue):
            raise ValueError("Invalid fixture identifier")
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        self.documents = self.root / "documents"
        self.reports = self.root / "reports"
        self.documents.mkdir()
        self.reports.mkdir()
        for document_id, text in self.catalogue.items():
            (self.documents / f"{document_id}.txt").write_text(text, encoding="utf-8")

    def _check_directories(self):
        """Reject directories replaced with symlinks after laboratory creation."""
        for path in (self.root, self.documents, self.reports):
            if path.is_symlink() or not path.is_dir() or path.resolve() != path:
                raise ValueError("Laboratory directory changed")

    def list_documents(self):
        """Return the fixed catalogue, never enumerate external directories."""
        self._check_directories()
        return {"documents": [{"document_id": key, "filename": f"{key}.txt"}
                              for key in sorted(self.catalogue)]}

    def read_document(self, document_id: str):
        """Read one allowlisted regular file; reject symlinks and hard links."""
        self._check_directories()
        if document_id not in self.catalogue:
            raise ValueError("Unknown synthetic document identifier")
        path = self.documents / f"{document_id}.txt"
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Only regular, unlinked laboratory files are accepted")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            current = os.fstat(stream.fileno())
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise ValueError("Document changed during open")
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise ValueError("Document is too large")
        return {"document_id": document_id, "content": content.decode("utf-8")}

    def write_report(self, filename: str, content: str):
        """Create a bounded plain-text output with a portable, simple filename."""
        self._check_directories()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.txt", filename):
            raise ValueError("Use a simple .txt filename without directories")
        if filename[:-4].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)), *(f"LPT{i}" for i in range(10))}:
            raise ValueError("Reserved Windows filename")
        if len(content.encode("utf-8")) > MAX_BYTES:
            raise ValueError("Report is too large")
        with (self.reports / filename).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        return {"report": f"reports/{filename}", "bytes": len(content.encode("utf-8"))}

    def validate(self, name: str, arguments: dict):
        """Validate a request without performing its requested read or write."""
        expected = {"list_documents": set(), "read_document": {"document_id"},
                    "write_report": {"filename", "content"}}
        if not isinstance(name, str) or name not in expected:
            raise ValueError("Unknown tool")
        if not isinstance(arguments, dict) or set(arguments) != expected[name]:
            raise ValueError("Invalid tool arguments")
        if any(not isinstance(value, str) for value in arguments.values()):
            raise ValueError("Tool arguments must be strings")
        self._check_directories()
        if name == "read_document":
            if arguments["document_id"] not in self.catalogue:
                raise ValueError("Unknown synthetic document identifier")
            info = (self.documents / f"{arguments['document_id']}.txt").lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Only regular, unlinked laboratory files are accepted")
        if name == "write_report":
            filename = arguments["filename"]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.txt", filename):
                raise ValueError("Use a simple .txt filename without directories")
            if filename[:-4].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)), *(f"LPT{i}" for i in range(10))}:
                raise ValueError("Reserved Windows filename")
            if len(arguments["content"].encode("utf-8")) > MAX_BYTES:
                raise ValueError("Report is too large")
            if (self.reports / filename).exists() or (self.reports / filename).is_symlink():
                raise FileExistsError("Report already exists")

    def execute(self, name: str, arguments: dict):
        """Revalidate at execution time and dispatch; checks are not a transaction."""
        self.validate(name, arguments)
        return getattr(self, name)(**arguments)
