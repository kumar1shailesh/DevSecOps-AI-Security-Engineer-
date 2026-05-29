from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse

from devsecops import __version__
from devsecops.api.auth import require_api_key
from devsecops.config import load_policy, settings
from devsecops.engine import scan_content, scan_path
from devsecops.models import ScanRequest, ScanResult
from devsecops.policy import evaluate_gate
from devsecops.reporters import to_cyclonedx_sbom, to_markdown, to_sarif
from devsecops.scanners import ALL_SCANNERS

api = FastAPI(
    title="DevSecOps + AI Security Scanner",
    version=__version__,
    description="Unified SAST / SCA / IaC / container / secrets / AI security scanning.",
)


@api.get("/health")
def health() -> dict:
    return {"ok": True, "version": __version__, "scanners": list(ALL_SCANNERS.keys())}


@api.get("/policy")
def policy(_=Depends(require_api_key)) -> dict:
    return load_policy() or {"_": "no policy loaded"}


@api.post("/scan/path", response_model=ScanResult)
def scan_local_path(req: ScanRequest, _=Depends(require_api_key)) -> ScanResult:
    if not req.path:
        raise HTTPException(status_code=400, detail="`path` required")
    if not Path(req.path).exists():
        raise HTTPException(status_code=404, detail=f"path not found: {req.path}")
    return scan_path(req.path, scanners=req.scanners)


@api.post("/scan/content", response_model=ScanResult)
def scan_inline(req: ScanRequest, _=Depends(require_api_key)) -> ScanResult:
    if req.content is None:
        raise HTTPException(status_code=400, detail="`content` required")
    return scan_content(req.content, filename=req.filename or "<inline>", scanners=req.scanners)


@api.post("/scan/upload", response_model=ScanResult)
async def scan_upload(
    file: UploadFile = File(...),
    _=Depends(require_api_key),
) -> ScanResult:
    raw = await file.read()
    if len(raw) > settings.max_file_size_bytes:
        raise HTTPException(status_code=413, detail="file too large")
    return scan_content(raw.decode("utf-8", errors="ignore"), filename=file.filename or "upload")


@api.post("/scan/path.sarif", response_class=PlainTextResponse)
def scan_sarif(req: ScanRequest, _=Depends(require_api_key)) -> str:
    if not req.path:
        raise HTTPException(status_code=400, detail="`path` required")
    return to_sarif(scan_path(req.path, scanners=req.scanners))


@api.post("/scan/path.md", response_class=PlainTextResponse)
def scan_markdown(req: ScanRequest, _=Depends(require_api_key)) -> str:
    if not req.path:
        raise HTTPException(status_code=400, detail="`path` required")
    return to_markdown(scan_path(req.path, scanners=req.scanners))


@api.post("/sbom", response_class=PlainTextResponse)
def sbom(req: ScanRequest, _=Depends(require_api_key)) -> str:
    if not req.path:
        raise HTTPException(status_code=400, detail="`path` required")
    return to_cyclonedx_sbom(req.path)


@api.post("/gate")
def gate(
    req: ScanRequest,
    gate_name: str = "pre_merge",
    _=Depends(require_api_key),
) -> dict:
    if not req.path:
        raise HTTPException(status_code=400, detail="`path` required")
    result = scan_path(req.path, scanners=req.scanners)
    passed, reasons = evaluate_gate(result, gate_name)
    return {"gate": gate_name, "passed": passed, "reasons": reasons, "summary": result.summary.model_dump()}


@api.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return _DASHBOARD_HTML


_DASHBOARD_HTML = """\
<!doctype html>
<html><head><title>DevSecOps + AI Security</title>
<style>
 body { font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; color: #222; }
 code { background: #f4f4f4; padding: 2px 6px; border-radius: 4px; }
 h1 { margin-bottom: 0; } small { color: #888; }
 ul { line-height: 1.7; }
</style></head>
<body>
<h1>DevSecOps + AI Security Scanner</h1>
<small>API up. Swagger at <a href="/docs">/docs</a>.</small>
<h2>Endpoints</h2>
<ul>
 <li><code>POST /scan/path</code> &mdash; scan a local directory</li>
 <li><code>POST /scan/content</code> &mdash; scan inline content</li>
 <li><code>POST /scan/upload</code> &mdash; multipart upload</li>
 <li><code>POST /scan/path.sarif</code> &mdash; SARIF for GitHub code scanning</li>
 <li><code>POST /scan/path.md</code> &mdash; Markdown PR-ready report</li>
 <li><code>POST /sbom</code> &mdash; CycloneDX SBOM</li>
 <li><code>POST /gate?gate_name=pre_merge</code> &mdash; pipeline gate decision</li>
</ul>
<p>All POSTs require <code>X-Api-Key</code>.</p>
</body></html>
"""


def main() -> None:
    import uvicorn

    uvicorn.run("devsecops.api.server:api", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
