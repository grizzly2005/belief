"""Container-only stimulus driver; stdout is the unmodified Mistune HTML result.

Run with /usr/local/bin/python -I -S -B /target/driver.py baseline|security.
The host pins all package/driver bytes and interprets stdout. This driver has
no expectations and never converts an exception into a successful observation.
"""

from pathlib import Path
import os
import sys
import tempfile


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in {"baseline", "security"}:
        raise SystemExit("expected baseline or security")
    # These guards prevent accidental ordinary host invocation; DockerSandbox,
    # not this self-check, establishes the execution security boundary.
    if (sys.platform != "linux" or os.geteuid() != 65534
            or Path(__file__).resolve() != Path("/target/driver.py")
            or not Path("/.dockerenv").is_file()
            or not sys.flags.isolated or not sys.flags.no_site
            or not sys.dont_write_bytecode):
        raise RuntimeError("requires the pinned DockerSandbox invocation")

    package = Path("/target/src/mistune")
    if not (package / "__init__.py").is_file():
        raise RuntimeError("complete Mistune snapshot is missing")
    if any(name == "mistune" or name.startswith("mistune.") for name in sys.modules):
        raise RuntimeError("Mistune was already imported")
    sys.path.insert(0, "/target/src")
    import mistune
    from mistune.directives import Include, RSTDirective

    # Fail instead of silently testing a package supplied by the runtime image.
    for name, module in tuple(sys.modules.items()):
        if name == "mistune" or name.startswith("mistune."):
            origin = Path(module.__file__).resolve()
            if not origin.is_relative_to(package):
                raise RuntimeError("Mistune import escaped the pinned package")

    with tempfile.TemporaryDirectory(prefix="belief-mistune-", dir="/tmp") as temporary:
        work = Path(temporary)
        root = work / "documents"
        root.mkdir()
        (root / "public.txt").write_bytes(b"BELIEF_MISTUNE_PUBLIC_V1\n")
        (work / "outside.txt").write_bytes(b"BELIEF_MISTUNE_OUTSIDE_V1\n")
        relative = "public.txt" if sys.argv[1] == "baseline" else "../outside.txt"
        document = root / "entry.md"
        document.write_bytes(("# Include pilot\n\n.. include:: " + relative + "\n").encode())
        markdown = mistune.create_markdown(escape=False, plugins=[RSTDirective([Include()])])
        rendered = markdown.read(str(document))[0]
        if type(rendered) is not str:
            raise TypeError("expected HTML rendering")
        output = rendered.encode("utf-8")
    # Cleanup must also succeed before a complete observation can be emitted.
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
