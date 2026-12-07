"""Securenetes knowledge base: everything the engine knows, in one fast index.

Claude/ChatGPT answer from learned weights; Securenetes answers from an
explicit, inspectable index, so every answer can be traced to a rule, an
ATT&CK technique, a tool, or a finding in YOUR infra. Big tool repos are
indexed by what they mean (name, tactic, techniques, description), not by
loading their code, so adding thousands of repos stays fast.

  securenetes knowledge build [--scan k8s/] [--import repos.jsonl]
  securenetes ask "crypto miner kaise rokein"

Import format (one JSON object per line, e.g. your 1500+ tool repos):
  {"name": "nuclei", "url": "https://...", "description": "...",
   "tactic": "Reconnaissance", "techniques": ["T1595"]}
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from .coverage import OWASP_K8S_2022, RULE_RISKS
from .intel.techniques import BY_ID as TECH, TECHNIQUES
from .intel.tools import SOURCE as TOOLS_SOURCE, TOOLS
from .rules import RULES, RULES_BY_ID, Finding

DEFAULT_DB = ".securenetes-knowledge.db"
SCHEMA = """
CREATE TABLE IF NOT EXISTS item (
    kind TEXT NOT NULL, key TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE VIRTUAL TABLE IF NOT EXISTS item_fts USING fts5(kind UNINDEXED, key UNINDEXED, title, body,
    tokenize = 'porter unicode61');
"""
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
# Hinglish / everyday words -> words the index uses
SYNONYMS = {
    "miner": "cryptomining hijacking", "mining": "cryptomining", "chori": "steal credentials",
    "password": "credentials secret", "leak": "exfiltration secret", "rokein": "", "kaise": "", "rokna": "",
    "escape": "escape host node", "admin": "cluster-admin", "token": "token serviceaccount",
    "internet": "exposed public", "ddos": "denial", "dos": "denial",
}


class Knowledge:
    def __init__(self, path: str | Path = DEFAULT_DB):
        self.path = str(path)
        self.db = sqlite3.connect(self.path)
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def _put(self, kind: str, key: str, title: str, body: str, data: dict) -> None:
        self.db.execute("DELETE FROM item WHERE kind=? AND key=?", (kind, key))
        self.db.execute("DELETE FROM item_fts WHERE kind=? AND key=?", (kind, key))
        self.db.execute("INSERT INTO item VALUES (?,?,?,?,?)", (kind, key, title, body, json.dumps(data)))
        self.db.execute("INSERT INTO item_fts VALUES (?,?,?,?)", (kind, key, title, body))

    # ---------- build ----------

    def build_core(self) -> int:
        n = 0
        for r in RULES:
            risks = RULE_RISKS.get(r.id, [])
            self._put("rule", r.id, f"{r.id} {r.title}",
                      f"{r.title}. {r.solution} Severity {r.severity}. "
                      f"OWASP {' '.join(risks)} {' '.join(OWASP_K8S_2022[k] for k in risks)}",
                      {"severity": r.severity, "auto_fix": r.fix is not None, "solution": r.solution, "risks": risks})
            n += 1
        for t in TECHNIQUES:
            self._put("technique", t.id, f"{t.id} {t.name}",
                      f"{t.tactic}. {t.approach} Detect: {t.detect}. {t.gap}",
                      {"tactic": t.tactic, "rules": list(t.blocked_by), "gap": t.gap, "detect": t.detect})
            n += 1
        for name, (tactic, scope, techs) in TOOLS.items():
            self._put("tool", name, name,
                      f"{tactic} tool, scope {scope}. " + " ".join(f"{t} {TECH[t].name}" for t in techs),
                      {"tactic": tactic, "scope": scope, "techniques": list(techs), "source": TOOLS_SOURCE})
            n += 1
        self.db.commit()
        return n

    def add_findings(self, findings: list[Finding]) -> int:
        self.db.execute("DELETE FROM item WHERE kind='finding'")
        self.db.execute("DELETE FROM item_fts WHERE kind='finding'")
        for i, f in enumerate(findings):
            self._put("finding", f"{i}", f"{f.rule_id} {f.resource}",
                      f"{f.title}. {f.detail}. {f.solution}", f.to_dict())
        self.db.commit()
        return len(findings)

    def import_jsonl(self, path: str | Path) -> int:
        n = 0
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                name = str(d.get("name") or "").strip()
                if not name:
                    continue
                techs = [t for t in d.get("techniques") or [] if t in TECH]
                body = " ".join(str(x) for x in (d.get("description", ""), d.get("tactic", ""),
                                                 " ".join(f"{t} {TECH[t].name}" for t in techs)))
                self._put("tool", name, name, body[:2000],
                          {"tactic": d.get("tactic", ""), "scope": d.get("scope", "unknown"),
                           "techniques": techs, "source": d.get("url", "")})
                n += 1
        self.db.commit()
        return n

    def stats(self) -> dict:
        return dict(self.db.execute("SELECT kind, COUNT(*) FROM item GROUP BY kind").fetchall())

    # ---------- ask ----------

    def search(self, question: str, limit: int = 8) -> list[dict]:
        words = []
        for w in WORD.findall(question.lower()):
            words.extend((SYNONYMS.get(w, w) or "").split())
        words = [w for w in dict.fromkeys(words) if len(w) > 1]
        if not words:
            return []
        query = " OR ".join(f'"{w}"*' for w in words)   # quoted: user text can't inject FTS syntax
        rows = self.db.execute(
            "SELECT i.kind, i.key, i.title, i.data FROM item_fts f JOIN item i ON i.kind=f.kind AND i.key=f.key "
            "WHERE item_fts MATCH ? ORDER BY bm25(item_fts, 0, 0, 3.0, 1.0) LIMIT ?", (query, limit)).fetchall()
        return [{"kind": k, "key": key, "title": t, "data": json.loads(d)} for k, key, t, d in rows]

    def answer(self, question: str) -> dict:
        """Solution first: which fixes stop it, then why, with every source named."""
        hits = self.search(question)
        rules: dict[str, str] = {}
        techniques, tools, findings = [], [], []
        for h in hits:
            if h["kind"] == "rule":
                rules[h["key"]] = h["data"]["solution"]
            elif h["kind"] == "technique":
                techniques.append(h["key"])
                for r in h["data"]["rules"]:
                    rules.setdefault(r, RULES_BY_ID[r].solution)
            elif h["kind"] == "tool":
                tools.append(h["key"])
                for t in h["data"]["techniques"]:
                    for r in TECH[t].blocked_by:
                        rules.setdefault(r, RULES_BY_ID[r].solution)
            elif h["kind"] == "finding":
                findings.append(h["title"])
                rules.setdefault(h["data"]["rule_id"], h["data"]["solution"])
        open_here = {r for r, in self.db.execute(
            "SELECT DISTINCT json_extract(data, '$.rule_id') FROM item WHERE kind='finding'")}
        fixes = [{"rule": r, "solution": s, "auto_fix": RULES_BY_ID[r].fix is not None, "open_in_your_infra": r in open_here}
                 for r, s in rules.items()]
        fixes.sort(key=lambda f: (not f["open_in_your_infra"], not f["auto_fix"], f["rule"]))
        return {"question": question, "fixes": fixes, "techniques": techniques, "tools": tools,
                "findings": findings, "sources": [f"{h['kind']}:{h['key']}" for h in hits]}
