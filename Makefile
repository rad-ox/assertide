PYTHON ?= python3
PREFIX_BIN ?= $(HOME)/.local/bin
COPILOT_SKILLS ?= $(HOME)/.copilot/skills
AGENTS_SKILLS ?= $(HOME)/.agents/skills

.DEFAULT_GOAL := ci
.PHONY: test smoke interop freeze-check svg-check demo check-no-keys export-check install uninstall install-local ci
.NOTPARALLEL:

smoke:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest discover -s evals/smoke -p 'smoke_test.py' -v

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

interop:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest discover -s tests -p 'test_*_evidence_interop.py' -v

freeze-check:
	@if [ -f evals/FREEZE_MANIFEST.json ]; then \
		PYTHONDONTWRITEBYTECODE=1 $(PYTHON) evals/run_spike_bench.py --dry-run >/dev/null; \
	else \
		echo "No freeze manifest in public export; skipping freeze-check."; \
	fi

define SVG_CHECK
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ns = "{http://www.w3.org/2000/svg}"
remote = re.compile(r"(?:[a-z][a-z0-9+.-]*://|(?<!:)//|@import)", re.I)
for name in ("icon", "logo", "banner", "workflow"):
    path = Path("assets") / (name + ".svg")
    raw = path.read_bytes()
    markup = raw.replace(b"\0", b"")
    if re.search(rb"<!DOCTYPE|<!ENTITY|<\?xml-stylesheet", markup, re.I):
        raise SystemExit(f"{path}: unexpected XML declaration")
    root = ET.fromstring(raw)
    title = root.find(ns + "title")
    if root.tag != ns + "svg" or not root.get("viewBox", "").strip() or title is None or not "".join(title.itertext()).strip():
        raise SystemExit(f"{path}: SVG must have a nonempty title and viewBox")
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1].casefold() == "script":
            raise SystemExit(f"{path}: script element")
        for key, value in node.attrib.items():
            if key.rsplit("}", 1)[-1] in {"href", "src", "base"} and not value.strip().startswith("#"):
                raise SystemExit(f"{path}: nonlocal resource reference")
        for value in (*node.attrib.values(), node.text or "", node.tail or ""):
            if remote.search(value) or any(
                not target.strip(" \t\r\n\"'").startswith("#")
                for target in re.findall(r"url\s*\(([^)]*)\)", value, re.I)
            ):
                raise SystemExit(f"{path}: external URL")
endef
export SVG_CHECK

svg-check:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -c "$$SVG_CHECK"

demo:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/assertide_demo.py

define KEY_CHECK
import os
from pathlib import Path
import re
import stat

marker = re.compile(rb"BEGIN[ \t]+[^\r\n]*PRIVATE KEY")

def fail(error):
    raise error

found = False
for directory, dirs, names in os.walk(".", onerror=fail):
    dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git"}]
    for name in names:
        if name.endswith(".pyc"):
            continue
        path = Path(directory) / name
        if stat.S_ISREG(path.lstat().st_mode):
            with path.open("rb") as stream:
                if any(marker.search(line) for line in stream):
                    print(f"Private key marker: {path}")
                    found = True
raise SystemExit(int(found))
endef
export KEY_CHECK

check-no-keys:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -c "$$KEY_CHECK"

export-check:
	@if [ -f scripts/export_public.py ]; then \
		PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/export_public.py --check; \
	fi

install-local:
	PIP_NO_INDEX=1 $(PYTHON) -m pip install --no-deps -e . --no-build-isolation

install:
	@for link in "$(PREFIX_BIN)/assertide" "$(COPILOT_SKILLS)/assertide" "$(AGENTS_SKILLS)/assertide"; do \
		if [ -e "$$link" ] && [ ! -L "$$link" ]; then \
			printf 'Refusing to replace %s (not a symlink)\n' "$$link" >&2; exit 1; \
		fi; \
	done
	mkdir -p "$(PREFIX_BIN)" "$(COPILOT_SKILLS)" "$(AGENTS_SKILLS)"
	ln -sfn "$(CURDIR)/scripts/assertide" "$(PREFIX_BIN)/assertide"
	@skill_src="$(CURDIR)"; \
	if [ -f "$(CURDIR)/skills/assertide/SKILL.md" ]; then skill_src="$(CURDIR)/skills/assertide"; fi; \
	ln -sfn "$$skill_src" "$(COPILOT_SKILLS)/assertide"; \
	ln -sfn "$$skill_src" "$(AGENTS_SKILLS)/assertide"
	@printf 'Installed assertide CLI -> %s/assertide\nInstalled skill links -> %s/assertide, %s/assertide\n' \
		"$(PREFIX_BIN)" "$(COPILOT_SKILLS)" "$(AGENTS_SKILLS)"

uninstall:
	@for link in "$(PREFIX_BIN)/assertide" "$(COPILOT_SKILLS)/assertide" "$(AGENTS_SKILLS)/assertide"; do \
		if [ -L "$$link" ]; then rm -f -- "$$link" || exit $$?; fi; \
	done

ci: smoke test freeze-check svg-check demo check-no-keys export-check
