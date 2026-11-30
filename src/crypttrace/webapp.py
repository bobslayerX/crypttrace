"""Local web UI for crypttrace.

A small Flask app that wraps the same modules the CLI uses and serves a
single-page frontend (an interactive fund-flow graph + address profile). Runs
entirely on the user's machine — no data leaves except the Etherscan/CoinGecko
calls the CLI already makes.

Launch with:  crypttrace serve   (then open http://127.0.0.1:8000)
"""
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory

from crypttrace.fetchers import etherscan
from crypttrace.labels import labels
from crypttrace import trace as trace_mod, funder as funder_mod, offramp as offramp_mod
from crypttrace import assets, prices, config, chains

_WEB_DIR = Path(__file__).parent / "web"

# Errors that mean "bad input / upstream said no", not "the app crashed".
_KNOWN_ERRORS = (chains.ChainError, etherscan.EtherscanError, ValueError)


def validate(address: str, chain: str):
    """Return a helpful message if the address obviously doesn't fit the chain."""
    a = (address or "").strip()
    if not a:
        return "Enter an address."
    if len(a) == 64 and all(c in "0123456789abcdefABCDEF" for c in a):
        return ("That looks like a transaction ID, not an address. "
                "Paste the wallet address instead.")
    if chains.is_evm(chain):
        if not (a.startswith("0x") and len(a) == 42):
            return f"'{a[:14]}…' is not an {chain} address (expected 0x…, 42 chars)."
    elif chain == "btc":
        if not (a.startswith(("1", "3", "bc1", "tb1")) and 25 <= len(a) <= 62):
            return f"'{a[:14]}…' is not a Bitcoin address (expected 1…, 3… or bc1…)."
    elif chains.is_utxo(chain):
        from crypttrace import addresses as _a
        ok, why = _a.validate(a, chain)
        if not ok:
            return f"'{a[:14]}…' is not a {chain.upper()} address: {why}."
    elif chain == "tron":
        if not (a.startswith("T") and len(a) == 34):
            return f"'{a[:14]}…' is not a Tron address (expected T…, 34 chars)."
    elif chain == "ton":
        from crypttrace import addresses as _a
        if not _a.validate(a, "ton")[0]:
            return f"'{a[:14]}…' is not a TON address (expected UQ…/EQ…, 48 chars)."
    return None


def create_app() -> Flask:
    app = Flask(__name__, static_folder=None)

    # Always answer the API in JSON — an HTML error page would break the frontend.
    @app.errorhandler(Exception)
    def _json_errors(e):
        code = getattr(e, "code", 500)
        return jsonify({"error": getattr(e, "description", None) or str(e)}), code

    @app.after_request
    def _no_cache(resp):
        # The UI is a single file that changes with every release; a cached copy
        # means users keep seeing an old interface after upgrading.
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["Expires"] = "0"
        return resp

    @app.route("/")
    def index():
        resp = send_from_directory(_WEB_DIR, "index.html")
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.route("/api/cases")
    def api_cases():
        from crypttrace import case
        return jsonify([Path(c["path"]).stem for c in case.all_cases()])

    @app.post("/api/cases")
    def api_create_case():
        from crypttrace import case
        data = request.get_json()
        if not isinstance(data, dict):
            return jsonify(error="Expected a case name, network and addresses."), 400
        name, chain, wallets = (data.get(key) for key in ("name", "chain", "addresses"))
        if not (isinstance(name, str) and isinstance(chain, str) and isinstance(wallets, list)
                and all(isinstance(wallet, str) for wallet in wallets)):
            return jsonify(error="Expected a case name, network and a list of addresses."), 400
        try:
            path = case.new_from_wallets(name.strip(), chain, wallets)
        except _KNOWN_ERRORS as e:
            return jsonify(error=str(e)), 400
        return jsonify(name=path.stem), 201

    @app.route("/api/cases/<name>/common-recipients")
    def api_common_recipients(name):
        from crypttrace import case
        # Only offer files in the local case library, never a client-supplied path.
        paths = {Path(c["path"]).stem: c["path"] for c in case.all_cases()}
        if name not in paths:
            return jsonify(error="Unknown case."), 404
        try:
            return jsonify(case.common_recipients(paths[name], request.args.get("chain", "eth")))
        except _KNOWN_ERRORS as e:
            return jsonify(error=str(e)), 400

    @app.route("/api/assets")
    def api_assets():
        """Which assets can be traced on a given chain (drives the UI dropdown)."""
        chain = request.args.get("chain", "eth")
        native = chains.symbol(chain)
        opts = [{"value": "native", "label": f"{native} (native)"}]
        for sym, meta in assets.tokens_for(chain).items():
            opts.append({"value": sym, "label": meta["symbol"]})
        return jsonify({"chain": chain, "assets": opts,
                        "tokens_supported": not chains.is_utxo(chain)})

    @app.route("/api/label")
    def api_label():
        addr = request.args.get("address", "")
        hit = labels.lookup(addr)
        return jsonify({
            "address": addr,
            "label": hit["name"] if hit else None,
            "type": labels.type_of(addr),
            "risk": labels.risk_score(addr),
        })

    @app.route("/api/profile")
    def api_profile():
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            bal = chains.balance(addr, chain)
            rows = chains.transfers(addr, chain, limit=1000)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        price = prices.native_price(chain)
        hit = labels.lookup(addr)
        return jsonify({
            "address": addr, "chain": chain,
            "balance": round(bal, 8),
            "balance_usd": prices.usd(bal, price),
            "symbol": chains.symbol(chain),
            "txs": len(rows),
            "first_seen": rows[-1]["timestamp"] if rows else None,
            "last_seen": rows[0]["timestamp"] if rows else None,
            "label": hit["name"] if hit else None,
            "type": labels.type_of(addr),
            "risk": labels.risk_score(addr),
            "explorer": chains.explorer_url(addr, chain),
            "deposits": chains.exchange_deposits(addr, chain)[:5],
        })

    @app.route("/api/transaction")
    def api_transaction():
        from crypttrace import transaction
        try:
            return jsonify(transaction.lookup(request.args.get("hash", ""), request.args.get("chain", "eth")))
        except _KNOWN_ERRORS as e:
            return jsonify(error=str(e)), 400

    @app.route("/api/trace")
    def api_trace():
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        depth = int(request.args.get("depth", 3))
        branching = int(request.args.get("branching", 3))
        asset_arg = request.args.get("asset", "eth")
        direction = request.args.get("direction", "out")
        if direction not in ("out", "in"):
            direction = "out"
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            asset = assets.resolve_asset(asset_arg, chain)
            after = int(request.args.get("after", 0))
            if not 0 <= after <= 253402300799:
                raise ValueError("Invalid trace start time.")
            if after:
                graph = trace_mod.build_graph(addr, chain, depth, branching, asset, direction, after=after)
            else:
                graph = trace_mod.build_graph(addr, chain, depth, branching, asset, direction)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        fmt = request.args.get("format", "")
        if fmt:                     # the same graph as a file for Gephi / Maltego
            from crypttrace import export as export_mod
            if fmt not in export_mod.FORMATS:
                return jsonify({"error": f"unknown format '{fmt}'"}), 400
            name = f"crypttrace_{chain}_{addr[:12]}_{direction}.{fmt}"
            return Response(export_mod.render(graph, chain, fmt), mimetype=export_mod.FORMATS[fmt][1],
                            headers={"Content-Disposition": f'attachment; filename="{name}"'})
        return jsonify(graph)

    @app.route("/api/assess")
    def api_assess():
        """The stated conclusion and the evidence it rests on."""
        from crypttrace import assess as assess_mod
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        asset_arg = request.args.get("asset", "native")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            asset = assets.resolve_asset(asset_arg, chain)
            a = assess_mod.assess(addr, chain, asset)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        return jsonify(a)

    @app.route("/api/evidence")
    def api_evidence():
        """Why does the tool claim this address is what it says it is?"""
        from crypttrace.labels import audit as audit_mod
        addr = request.args.get("address", "")
        return jsonify(audit_mod.evidence(addr))

    @app.route("/api/verify")
    def api_verify():
        """Cross-check the tool's totals against the chain's own figures."""
        from crypttrace import verify as verify_mod
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        asset_arg = request.args.get("asset", "native")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            asset = assets.resolve_asset(asset_arg, chain)
            v = verify_mod.reconcile(addr, chain, asset)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        v["headline"] = verify_mod.headline(v)
        v["symbol"] = asset["symbol"] if asset else chains.symbol(chain)
        return jsonify(v)

    @app.route("/api/check")
    def api_check():
        from crypttrace import drain
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            res = drain.check(addr, chain)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        res["to_explorer"] = chains.explorer_url(res["to"], chain) if res.get("to") else None
        return jsonify(res)

    @app.route("/api/evidence-pack")
    def api_evidence_pack():
        from crypttrace import evidence as ev
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        lang = request.args.get("lang", "en")
        bad = validate(addr, chain)
        if bad or lang not in ev.T:
            return jsonify({"error": bad or "lang must be en or ru"}), 400
        try:
            doc = ev.build(addr, chain)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        name = f"evidence_{chain}_{addr[:12]}_{lang}"
        if request.args.get("format") == "pdf":
            from crypttrace import pdf as pdf_mod
            try:
                body = ev.render_pdf(doc, lang)
            except pdf_mod.PdfError as e:
                return jsonify({"error": str(e)}), 400
            resp = app.response_class(body, mimetype="application/pdf")
            resp.headers["Content-Disposition"] = f"attachment; filename={name}.pdf"
            return resp
        resp = app.response_class(ev.render_html(doc, lang), mimetype="text/html")
        resp.headers["Content-Disposition"] = f"attachment; filename={name}.html"
        return resp

    @app.route("/api/victims")
    def api_victims():
        """Addresses that fed this wallet — in a mass theft, the victim list."""
        from crypttrace import analysis
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        depth = int(request.args.get("depth", 1))
        asset_arg = request.args.get("asset", "native")
        include_dust = request.args.get("dust") == "1"
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            asset = assets.resolve_asset(asset_arg, chain)
            rows = analysis.collect_sources(addr, chain, depth, asset,
                                            min_value=0.0 if include_dust else None)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        sym = asset["symbol"] if asset else chains.symbol(chain)
        return jsonify({
            "symbol": sym,
            "total": round(sum(r["value"] for r in rows), 8),
            "count": len(rows),
            "rows": [{
                "address": r["address"], "hop": r.get("hop", 1),
                "value": round(r["value"], 8), "txs": r["txs"],
                "first_seen": r.get("first_ts"), "last_seen": r.get("last_ts"),
                "nfts": r.get("nfts", 0),
                "label": r.get("label", ""), "type": r.get("type", "unknown"),
                "into": r.get("into", ""),
                "explorer": chains.explorer_url(r["address"], chain),
            } for r in rows],
        })

    @app.route("/api/timeline")
    def api_timeline():
        """When the money moved, plus a plain-language read on the timing."""
        from crypttrace import analysis
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        asset_arg = request.args.get("asset", "native")
        buckets = int(request.args.get("buckets", 24))
        include_dust = request.args.get("dust") == "1"
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        try:
            asset = assets.resolve_asset(asset_arg, chain)
            tl = analysis.timeline(addr, chain, asset, buckets=buckets,
                                   min_value=0.0 if include_dust else None)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        burst = tl.get("burst")
        return jsonify({
            "symbol": asset["symbol"] if asset else chains.symbol(chain),
            "events": tl["events"], "buckets": tl["buckets"],
            "first_ts": tl["first_ts"], "last_ts": tl["last_ts"],
            "in_total": tl["in_total"], "out_total": tl["out_total"],
            "dust_skipped": tl.get("dust_skipped", 0),
            "burst": ({"span_seconds": burst[0], "count": burst[1],
                       "start": burst[2], "end": burst[3]} if burst else None),
            "verdict": analysis.describe_burst(burst, tl["events"]),
        })

    @app.route("/api/funder")
    def api_funder():
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        if validate(addr, chain):
            return jsonify({"hops": []})
        try:
            hops = funder_mod.funding_chain(addr, chain, 6)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        return jsonify({"hops": hops})

    @app.route("/api/poisoning")
    def api_poisoning():
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        from crypttrace import poisoning
        try:
            return jsonify({"lookalikes": poisoning.lookalikes(addr, chain),
                            "lured": poisoning.baited_payments(addr, chain),
                            "campaign": poisoning.campaign(addr, chain)})
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/report")
    def api_report():
        """The HTML case file, built in memory and handed over as a download."""
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        from crypttrace import report as report_mod
        try:
            asset = assets.resolve_asset(request.args.get("asset") or None, chain)
            depth = max(1, min(5, int(request.args.get("depth", 3))))
            data, raw, digest = report_mod.build(addr, chain, depth, 3, asset)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        name = report_mod.case_name(addr, chain) + ".html"
        return Response(report_mod.render_html(data, raw, digest, None), mimetype="text/html",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.route("/api/freeze")
    def api_freeze():
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        bad = validate(addr, chain)
        if bad:
            return jsonify({"error": bad}), 400
        from crypttrace import freeze as freeze_mod
        return jsonify({"freeze": freeze_mod.check(addr, chain),
                        "exchange": labels.type_of(addr) == "exchange"})

    @app.route("/api/offramp")
    def api_offramp():
        addr = request.args.get("address", "")
        chain = request.args.get("chain", "eth")
        if validate(addr, chain):
            return jsonify({"offramp": None})
        try:
            hit = offramp_mod.detect(addr, chain)
        except _KNOWN_ERRORS as e:
            return jsonify({"error": str(e)}), 400
        return jsonify({"offramp": hit})

    return app


def where() -> dict:
    """Which files this process is actually running — the answer to 'my edits
    aren't showing up', which usually means a stale non-editable install is
    shadowing the source tree."""
    import crypttrace
    index = _WEB_DIR / "index.html"
    return {
        "package": str(Path(crypttrace.__file__).parent),
        "index_html": str(index),
        "exists": index.exists(),
        "size": index.stat().st_size if index.exists() else 0,
        "modified": (datetime.fromtimestamp(index.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                     if index.exists() else "-"),
        "editable": "site-packages" not in str(_WEB_DIR),
    }


def serve(host: str = "127.0.0.1", port: int = 8000, debug: bool = False) -> None:
    create_app().run(host=host, port=port, debug=debug)
