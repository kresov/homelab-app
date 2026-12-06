"""NetBox-style list pages: search, filter dropdowns, removable chips, sorting, paging, CSV export
and a column picker, shared by every object type."""
import csv
import io
from dataclasses import dataclass, field
from typing import Any, Callable

from flask import Response, render_template, request, url_for
from markupsafe import Markup, escape

PAGE = 50


@dataclass
class Column:
    key: str
    label: str
    value: Callable[[Any], Any]  # plain value, also used for CSV and sorting
    html: Callable[[Any], Any] | None = None
    optional: bool = False  # can be hidden with the column picker
    num: bool = False


@dataclass
class Filter:
    name: str
    label: str
    options: list[tuple[str, str]]
    test: Callable[[Any, str], bool]


@dataclass
class ListSpec:
    title: str
    endpoint: str
    rows: Callable[[], list]
    columns: list[Column]
    search: Callable[[Any], str]  # text the ?q= search looks in
    filters: list[Filter] = field(default_factory=list)
    lede: str = ""
    actions: list[tuple[str, str]] = field(default_factory=list)  # (label, url) buttons
    row_class: Callable[[Any], str] | None = None
    default_sort: str | None = None


def link(text, url) -> Markup:
    return Markup(f'<a class="strong" href="{escape(url)}">{escape(text)}</a>')


def chip(text, cls="") -> Markup:
    return Markup(f'<span class="chip {escape(cls)}">{escape(text)}</span>') if text else Markup("")


def _sort_key(v):
    if v is None:
        return (1, "")
    if isinstance(v, (int, float)):
        return (0, v)
    return (0, str(v).lower())


def render(spec: ListSpec) -> Response | str:
    args = request.args
    q = (args.get("q") or "").strip().lower()
    rows = spec.rows()
    if q:
        rows = [r for r in rows if q in (spec.search(r) or "").lower()]
    active = {}
    for f in spec.filters:
        v = args.get(f.name)
        if v:
            active[f.name] = v
            rows = [r for r in rows if f.test(r, v)]
    sort = args.get("sort") or spec.default_sort
    cols = {c.key: c for c in spec.columns}
    if sort and sort.lstrip("-") in cols:
        col = cols[sort.lstrip("-")]
        rows = sorted(rows, key=lambda r: _sort_key(col.value(r)), reverse=sort.startswith("-"))

    if args.get("format") == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([c.label for c in spec.columns])
        for r in rows:
            w.writerow(["" if c.value(r) is None else c.value(r) for c in spec.columns])
        name = spec.endpoint.split(".")[-1]
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})

    total = len(rows)
    pages = max(1, -(-total // PAGE))
    try:
        page = min(max(1, int(args.get("page", 1))), pages)
    except ValueError:
        page = 1
    shown = rows[(page - 1) * PAGE: page * PAGE]

    base = {k: v for k, v in args.items() if k not in ("page", "format")}

    def url_with(**kw):
        params = {**base, **kw}
        return url_for(spec.endpoint, **{k: v for k, v in params.items() if v not in (None, "")})

    chips = []
    if q:
        chips.append((f"search: {q}", url_with(q=None)))
    labels = {f.name: dict(f.options) for f in spec.filters}
    for name, v in active.items():
        f = next(f for f in spec.filters if f.name == name)
        chips.append((f"{f.label}: {labels[name].get(v, v)}", url_with(**{name: None})))

    def cell(c, r):
        if c.html:
            return c.html(r)
        v = c.value(r)
        return Markup('<span class="muted">—</span>') if v in (None, "") else v

    return render_template(
        "list.html", spec=spec, rows=shown, cell=cell, total=total, page=page, pages=pages,
        first=(page - 1) * PAGE + 1 if total else 0, last=min(page * PAGE, total),
        f=args, active=active, chips=chips, url_with=url_with, sort=sort,
        clear_url=url_for(spec.endpoint), csv_url=url_with(format="csv"),
    )
