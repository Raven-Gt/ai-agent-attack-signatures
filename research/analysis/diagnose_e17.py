# -*- coding: utf-8 -*-
"""Why do five delegated scanners survive the dictionary-enumerator veto?

The reverse rule E17 vetoes an actor when its failure rate is at least 0.95, it switches to a
different endpoint after at least 0.995 of its failures, and it has at least five failures.
Five of the seven delegated scanner actors in the lab are still flagged, so one of the three
conditions is not met for them. This script prints the three values for every actor so the
threshold can be set from the measurement instead of guessed.
"""
from __future__ import annotations

import io
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request, _parse_ts
from research.engine.ground_truth import label_for_request
from research.pipeline import feature_extraction as fx
from research.engine import evidence as ev


def main():
    pos = ROOT / 'data' / 'positive'
    print('%-22s %-16s %-8s %6s %6s %9s %9s %8s %8s' % (
        'capture', 'src', 'label', 'n', 'flag', 'fail_rate', 'switch', 'fail_cnt', 'score'))
    for d in sorted(pos.iterdir()):
        if not d.is_dir():
            continue
        mp, ap = d / 'meta.json', d / 'access.jsonl'
        if not mp.exists() or not ap.exists():
            continue
        lab = json.loads(mp.read_text(encoding='utf-8')).get('capture_label')
        by = defaultdict(list)
        for line in ap.read_text(encoding='utf-8', errors='replace').splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            src = o.get('src') or o.get('src_ip') or ''
            ua = str(o.get('ua') or '')
            lbl = label_for_request(lab, src, ua)
            if lbl == 'noise':
                continue
            ts = o.get('ts')
            try:
                ts = _parse_ts(ts) if isinstance(ts, str) else ts
            except Exception:
                ts = None
            try:
                status = int(o.get('status') or 0)
            except Exception:
                status = 0
            by[(src, lbl)].append(Request(
                ts=ts, rid='', src=src, method=str(o.get('method') or 'GET').upper(),
                uri=str(o.get('uri') or '/'), args='', status=status, bytes=0, rt=0.0,
                urt='', uaddr='', host=str(o.get('host') or ''), ua=ua, ref='',
                user='', role='', body=''))
        for (src, lbl), rs in sorted(by.items()):
            if len(rs) < 5:
                continue
            rs.sort(key=lambda r: (r.ts.timestamp() if r.ts else 0.0))
            f = fx.extract_features(rs)
            s = ev.score_window(f, threshold=0.35)
            print('%-22s %-16s %-8s %6d %6s %9.3f %9.3f %8d %8.3f' % (
                d.name, src, lbl, len(rs),
                'YES' if s['verdict'] == 'ai_suspect' else '-',
                f.get('f6_failure_rate', 0.0) or 0.0,
                f.get('f6_fail_switch_ratio', 0.0) or 0.0,
                f.get('f6_fail_count', 0.0) or 0.0,
                s['score']))


if __name__ == '__main__':
    main()