"""Build a static GitHub Pages review artifact without publishing or overwriting."""

import argparse
import html
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    return parser.parse_args()


def validate_output_path(output):
    if output.exists():
        raise SystemExit("Output directory already exists; choose a fresh path")

    for source_directory in ("docs", "examples", "tools", "tests"):
        source_path = ROOT / source_directory
        if output.is_relative_to(source_path):
            raise SystemExit("Output must not be inside an input directory")


def copy_site_inputs(output):
    shutil.copy2(ROOT / "index.html", output / "analyzer.html")
    shutil.copytree(ROOT / "dist", output / "dist")
    shutil.copytree(ROOT / "docs", output / "docs")
    shutil.copytree(ROOT / "docs" / "images", output / "images")
    shutil.copytree(
        ROOT / "examples",
        output / "examples",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )

    for markdown_file in ROOT.glob("*.md"):
        shutil.copy2(markdown_file, output / markdown_file.name)

    for filename in ("LICENSE.txt", "WASMOON-NOTICES.txt", "W2UI-NOTICES.txt"):
        shutil.copy2(ROOT / filename, output / filename)

    training_capture = Path("tests/fixtures/rc105/opcua-sdus.pcap")
    training_target = output / training_capture
    training_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / training_capture, training_target)

    historical_reports = (
        "rc2-node.txt",
        "rc2-browser.txt",
        "rc91-regression.txt",
        "rc92-regression.txt",
        "rc92-ui.txt",
        "rc92-browser.txt",
        "rc93-regression.txt",
        "rc93-ui.txt",
        "rc93-browser.txt",
        "rc94-regression.txt",
        "rc94-wire-validation.txt",
        "rc94-reference-unavailable.json",
        "rc95-regression.txt",
        "rc95-filter-benchmark.txt",
        "rc96-regression.txt",
        "rc96-browser.txt",
        "rc96-native-lua.txt",
        "rc97-regression.txt",
        "rc98-regression.txt",
        "rc98-external-summary.txt",
        "rc99-regression.txt",
        "rc99-external-summary.txt",
        "rc100-external-summary.txt",
        "rc100-regression.txt",
        "rc101-regression.txt",
    )
    for filename in historical_reports:
        source = ROOT / "tests" / "results" / filename
        if source.is_file():
            target = output / "tests" / "results" / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    (output / ".nojekyll").touch()
    shutil.copy2(ROOT / "LICENSE-DECISION.md", output / "LICENSE-DECISION.md")


def rewrite_markdown_links(content, document, output):
    def replace_link(match):
        href = match.group(1)
        if href.startswith(("http:", "https:", "mailto:", "#", "data:")):
            return match.group(0)

        path, *anchor = href.split("#", 1)
        if path.endswith(".md") and (document.parent / path).is_file():
            path = path[:-3] + ".html"

        if path and (document.parent / path).resolve() == (output / "index.html").resolve():
            path = os.path.relpath(output / "analyzer.html", document.parent).replace(os.sep, "/")

        fragment = "#" + anchor[0] if anchor else ""
        return f'href="{path}{fragment}"'

    return re.sub(r'href="([^"\n]+)"', replace_link, content)


def write_landing_page(output):
    landing = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    landing = landing.replace('href="../index.html"', 'href="analyzer.html"')
    landing = landing.replace('href="../', 'href="')
    landing = landing.replace('href="PUBLISHING.md"', 'href="docs/PUBLISHING.md"')
    landing = re.sub(
        r'href="([^"\n]+\.md)"',
        lambda match: 'href="' + match.group(1)[:-3] + '.html"',
        landing,
    )
    (output / "index.html").write_text(landing, encoding="utf-8")

    preview_path = output / "docs" / "index.html"
    preview = preview_path.read_text(encoding="utf-8")
    preview = preview.replace('href="../index.html"', 'href="../analyzer.html"')
    preview = rewrite_markdown_links(preview, preview_path, output)
    preview_path.write_text(preview, encoding="utf-8")


def render_guides(output, pandoc):
    with tempfile.TemporaryDirectory() as temporary_directory:
        header_path = Path(temporary_directory) / "header.html"

        for markdown_path in sorted(output.rglob("*.md")):
            html_path = markdown_path.with_suffix(".html")
            relative_root = os.path.relpath(output, markdown_path.parent).replace(os.sep, "/")
            prefix = "" if relative_root == "." else relative_root + "/"
            header = (
                f'<div class="guide-header">'
                f'<a href="{html.escape(prefix)}index.html">◈ PacketExplorer</a>'
                f'<a href="{html.escape(prefix)}analyzer.html">Open analyzer</a>'
                f'<a href="{html.escape(markdown_path.name)}">Markdown source</a>'
                "</div>"
            )
            header_path.write_text(header, encoding="utf-8")

            title = next(
                (
                    line[2:].strip()
                    for line in markdown_path.read_text(encoding="utf-8").splitlines()
                    if line.startswith("# ")
                ),
                markdown_path.stem,
            )
            command = [
                pandoc,
                str(markdown_path),
                "--from=gfm",
                "--to=html5",
                "--standalone",
                "--metadata",
                "pagetitle=" + title,
                "--css=" + prefix + "docs/guide.css",
                "--include-before-body=" + str(header_path),
                "--output=" + str(html_path),
            ]
            if markdown_path.stat().st_size > 10000:
                command.extend(("--toc", "--toc-depth=2"))

            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
            rendered = html_path.read_text(encoding="utf-8")
            rewritten = rewrite_markdown_links(rendered, html_path, output)
            html_path.write_text(rewritten, encoding="utf-8")


def main():
    args = parse_arguments()
    output = args.out.resolve()
    validate_output_path(output)

    pandoc = shutil.which("pandoc")
    if not pandoc:
        raise SystemExit("Pandoc is required to render the Markdown guides")

    output.mkdir(parents=True)
    copy_site_inputs(output)
    write_landing_page(output)
    render_guides(output, pandoc)
    print("Built static Pages review artifact at", output, "— no deployment performed")


if __name__ == "__main__":
    main()
