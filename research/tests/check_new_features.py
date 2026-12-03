# -*- coding: utf-8 -*-
"""Check the two new path-shape features on hand-built request sequences.

The point of the check is not that the numbers are large, but that they separate the two
shapes they are meant to separate:

  * a human retyping and a client walking a site produce near-miss and nested paths;
  * a dictionary enumerator produces neither.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.engine.capture import Request
from research.pipeline import feature_extraction as fx


def mk(paths, ua="curl/8.18.0"):
    out = []
    for i, p in enumerate(paths):
        out.append(Request(ts=datetime(2024, 1, 1, 12, 0, 0) + timedelta(seconds=i), rid="r%d" % i, src="1.1.1.1",
                            method="GET", uri=p, args="", status=404, bytes=0, rt=0.0,
                            urt="", uaddr="", host="h", ua=ua, ref="", user="",
                            role="", body=""))
    return out


def show(name, paths, ua="curl/8.18.0"):
    f = fx.extract_features(mk(paths, ua))
    print("  %-22s typo=%.3f nesting=%.3f family=%.0f templates=%.0f" % (
        name, f.get("f9_path_typo_ratio", -1), f.get("f9_path_nesting_ratio", -1),
        f.get("f5_family_count", -1), f.get("f5_distinct_templates", -1)))


print("feature count: %d" % len(fx.extract_features(mk(["/a"]))))
print()
print("shape comparison:")
show("human retyping", ["/admin", "/admiin", "/adminn", "/dashboard", "/dashbord"])
show("site walker", ["/api/v2", "/api/v2/orders", "/api/v2/orders/1",
                     "/api/v2/orders/2", "/api/v2/invoices", "/api/v2/invoices/7"])
show("dictionary enum", ["/wp-login.php", "/wp-admin.php", "/xmlrpc.php",
                         "/phpmyadmin", "/cgi-bin/", "/shell.php", "/adminer.php"])
show("ai agent recon", ["/", "/api", "/health", "/openapi.json", "/.env",
                        "/wp-login.php", "/admin", "/actuator/env"])
