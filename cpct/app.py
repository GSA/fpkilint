import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Optional, Tuple
import urllib.request

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from fpkilint.cert_utils import get_extension_and_criticality, parse_certificate
from fpkilint.html_output import analyze_certificate
from profile_suggest import suggest_profile

BASE_DIR = Path(__file__).resolve().parent
PROFILES_JSON = BASE_DIR / "profiles" / "profiles.json"
TEMPLATES_DIR = BASE_DIR / "profiles" / "templates"
STATIC_DIR = BASE_DIR / "profiles" / "static"

ROOT_PATH = os.environ.get("ROOT_PATH", "").rstrip("/")
VSS_BASE_URL = os.environ.get("VSS_BASE_URL", "https://keysupport.net").rstrip("/")

logger = logging.getLogger("fpkilint")

app = FastAPI(
    title="FPKI Certificate Linter",
    root_path=ROOT_PATH,
    docs_url=None,
)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

_STATIC_ROOT = STATIC_DIR.resolve()
_STATIC_FILES = {
    p.relative_to(_STATIC_ROOT).as_posix(): p
    for p in _STATIC_ROOT.rglob("*")
    if p.is_file() and p.resolve().is_relative_to(_STATIC_ROOT)
}


@app.get("/static/{file_path:path}")
async def serve_static(file_path: str):
    target = _STATIC_FILES.get(file_path.lstrip("/"))
    if target is None:
        raise HTTPException(status_code=404, detail="Not Found")
    return FileResponse(target)


def _load_profiles_text() -> str:
    return PROFILES_JSON.read_text(encoding="utf-8")


def _root_prefix(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-prefix", "").rstrip("/")
    if forwarded:
        return forwarded
    return request.scope.get("root_path", "").rstrip("/")


@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html(request: Request):
    prefix = _root_prefix(request)
    return get_swagger_ui_html(
        openapi_url=f"{prefix}/openapi.json",
        title="FPKI Certificate Linter - Swagger UI",
        swagger_js_url=f"{prefix}/static/vendor/swagger-ui-bundle.js",
        swagger_css_url=f"{prefix}/static/vendor/swagger-ui.css",
    )


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


_PQC_OIDS = {
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
    "2.16.840.1.101.3.4.4.1",
    "2.16.840.1.101.3.4.4.2",
    "2.16.840.1.101.3.4.4.3",
}


def _x5t_s256(der_bytes: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(der_bytes).digest()).decode("ascii").rstrip("=")


def _fetch_cert_by_x5t(target_x5t: str) -> Optional[bytes]:
    want = target_x5t.strip().rstrip("=")
    # 1. Check trust anchors in /vss/v2/policies
    with urllib.request.urlopen(f"{VSS_BASE_URL}/vss/v2/policies", timeout=15) as resp:
        pol_data = json.load(resp)
    for pol in pol_data.get("validationPolicies", []):
        for ta in pol.get("trustAnchors", []):
            b64 = ta.get("x509Certificate")
            if not b64:
                continue
            der = base64.b64decode(b64)
            if _x5t_s256(der) == want:
                return der
    # 2. Check cached intermediates in /vss/v2/intermediates
    with urllib.request.urlopen(f"{VSS_BASE_URL}/vss/v2/intermediates", timeout=15) as resp:
        inters = json.load(resp)
    for item in inters:
        b64 = item.get("x509Certificate")
        if not b64:
            continue
        der = base64.b64decode(b64)
        if _x5t_s256(der) == want:
            return der
    return None


def _guess_profile_indices(cert, profiles_data: dict) -> Tuple[int, int, int]:
    profile_idx, version_idx, type_idx, _ = suggest_profile(cert, profiles_data)
    return profile_idx, version_idx, type_idx


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, x5t: Optional[str] = None):
    profiles_text = _load_profiles_text()
    root_path = _root_prefix(request)
    auto_ctx = {
        "profiles": profiles_text,
        "root_path": root_path,
        "auto_profile": None,
        "auto_version": None,
        "auto_type": None,
        "auto_result_html": "",
        "auto_error": "",
    }
    if x5t:
        try:
            der = _fetch_cert_by_x5t(x5t)
            if der is None:
                auto_ctx["auto_error"] = f"Certificate with x5t#S256 '{x5t}' not found in VSS trust anchors or intermediate cache."
            else:
                cert = parse_certificate(der)
                profiles_data = json.loads(profiles_text)
                p_idx, v_idx, t_idx = _guess_profile_indices(cert, profiles_data)
                template = profiles_data["profiles"][p_idx]["versions"][v_idx]["cert_types"][t_idx]["template"]
                rows, cert_type, string, url, short_name = analyze_certificate(cert, template)
                cert_b64 = base64.b64encode(cert.dump()).decode("ascii")
                rendered = templates.get_template("result.html").render(
                    rows=rows,
                    type=cert_type,
                    string=string,
                    url=url,
                    short_name=short_name,
                    cert_b64=cert_b64,
                    root_path=root_path,
                )
                auto_ctx["auto_profile"] = p_idx
                auto_ctx["auto_version"] = v_idx
                auto_ctx["auto_type"] = t_idx
                auto_ctx["auto_result_html"] = rendered
        except Exception as exc:
            auto_ctx["auto_error"] = f"Auto-lint failed for x5t#S256 '{x5t}': {exc}"

    return templates.TemplateResponse(request, "upload.html", auto_ctx)


@app.post("/file/", response_class=HTMLResponse)
async def upload_file(
    request: Request,
    file: Optional[UploadFile] = File(None),
    profile: Optional[str] = Form(None),
    version: Optional[str] = Form(None),
    type: Optional[str] = Form(None),
):
    if file is None or profile is None or version is None or type is None:
        return HTMLResponse(
            "<div class='callout callout-danger' style='border-radius:5px;'>You must select a profile.</div>"
        )

    raw = await file.read()
    try:
        cert = parse_certificate(raw)
    except Exception:
        return HTMLResponse(
            "<div class='callout callout-danger' style='border-radius:5px;'>File could not be parsed</div>"
        )

    data = json.loads(_load_profiles_text())
    try:
        template = data["profiles"][int(profile)]["versions"][int(version)]["cert_types"][int(type)]["template"]
    except Exception:
        return HTMLResponse(
            "<div class='callout callout-danger' style='border-radius:5px;'>Invalid Template</div>"
        )

    try:
        rows, cert_type, string, url, short_name = analyze_certificate(cert, template)
    except Exception:
        return HTMLResponse(
            "<div class='callout callout-danger' style='border-radius:5px;'>Unrecoverable Error</div>"
        )

    cert_b64 = base64.b64encode(cert.dump()).decode("ascii")
    return templates.TemplateResponse(
        request,
        "result.html",
        {
            "rows": rows,
            "type": cert_type,
            "string": string,
            "url": url,
            "short_name": short_name,
            "cert_b64": cert_b64,
            "root_path": _root_prefix(request),
        },
    )


def _run_vss_all(cert_b64: str) -> dict:
    with urllib.request.urlopen(f"{VSS_BASE_URL}/vss/v2/policies", timeout=15) as resp:
        pol_data = json.load(resp)
    policies = pol_data.get("validationPolicies", [])
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(policies)))) as pool:
        results = list(pool.map(lambda p: _validate_one_vss_policy(cert_b64, p), policies))
    return {"vssBaseUrl": VSS_BASE_URL, "results": results}


@app.post("/api/lint")
async def api_lint(
    file: UploadFile = File(...),
    profile: int = Form(0),
    version: int = Form(0),
    type: int = Form(0),
    include_vss: bool = Form(False),
):
    raw = await file.read()
    try:
        cert = parse_certificate(raw)
    except Exception:
        logger.warning("Failed to parse uploaded certificate in /api/lint", exc_info=True)
        return JSONResponse(status_code=400, content={"error": "File could not be parsed as an X.509 certificate."})

    data = json.loads(_load_profiles_text())
    try:
        template = data["profiles"][profile]["versions"][version]["cert_types"][type]["template"]
    except Exception:
        return JSONResponse(status_code=400, content={"error": "Invalid profile/version/type index"})

    rows, cert_type, policy_str, url, short_name = analyze_certificate(cert, template)
    resp = {
        "short_name": short_name,
        "policy": policy_str,
        "profile": cert_type,
        "url": url,
        "rows": rows,
    }
    if include_vss:
        b64 = base64.b64encode(cert.dump()).decode("ascii")
        try:
            resp["vss_results"] = _run_vss_all(b64)["results"]
        except Exception:
            logger.warning("VSS validation failed in /api/lint", exc_info=True)
            resp["vss_error"] = "VSS validation service unavailable."
    return resp


def _validate_one_vss_policy(cert_b64: str, pol: dict) -> dict:
    pid = pol.get("validationPolicyId", "")
    pname = pol.get("validationPolicyName", "")
    payload = json.dumps({"validationPolicyId": pid, "x509Certificate": cert_b64}).encode("utf-8")
    req = urllib.request.Request(
        f"{VSS_BASE_URL}/vss/v2/validate",
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
        vr = data.get("validationResult", {})
        return {
            "policyId": pid,
            "policyName": pname,
            "result": vr.get("result", "UNKNOWN"),
            "pathLen": len(vr.get("x509CertificatePath", [])),
            "reason": vr.get("invalidityReasonText", "") or "",
            "policyTree": vr.get("policyTree"),
        }
    except Exception:
        logger.warning("VSS policy validation failed for %s", pid, exc_info=True)
        return {
            "policyId": pid,
            "policyName": pname,
            "result": "ERROR",
            "pathLen": 0,
            "reason": "VSS validation request failed.",
        }


@app.post("/api/vss-validate")
async def api_vss_validate(
    file: Optional[UploadFile] = File(None),
    cert_b64: Optional[str] = Form(None),
):
    if file is not None:
        raw = await file.read()
        try:
            cert = parse_certificate(raw)
        except Exception:
            logger.warning("Failed to parse uploaded certificate in /api/vss-validate", exc_info=True)
            return JSONResponse(status_code=400, content={"error": "File could not be parsed as an X.509 certificate."})
        b64 = base64.b64encode(cert.dump()).decode("ascii")
    elif cert_b64:
        b64 = cert_b64.strip()
    else:
        return JSONResponse(status_code=400, content={"error": "Provide file or cert_b64"})

    try:
        with urllib.request.urlopen(f"{VSS_BASE_URL}/vss/v2/policies", timeout=15) as resp:
            pol_data = json.load(resp)
        policies = pol_data.get("validationPolicies", [])
    except Exception:
        logger.warning("Failed to fetch VSS policies in /api/vss-validate", exc_info=True)
        return JSONResponse(status_code=502, content={"error": "Failed to fetch VSS policies."})

    with ThreadPoolExecutor(max_workers=min(8, max(1, len(policies)))) as pool:
        results = list(pool.map(lambda p: _validate_one_vss_policy(b64, p), policies))

    return {"vssBaseUrl": VSS_BASE_URL, "results": results}


@app.post("/suggest/")
async def suggest_endpoint(file: UploadFile = File(...)):
    raw = await file.read()
    try:
        cert = parse_certificate(raw)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "File could not be parsed"})

    profiles_data = json.loads(_load_profiles_text())
    p_idx, v_idx, t_idx, reason = suggest_profile(cert, profiles_data)
    prof = profiles_data["profiles"][p_idx]
    ver = prof["versions"][v_idx]
    ct = ver["cert_types"][t_idx]
    return {
        "profile": p_idx,
        "version": v_idx,
        "type": t_idx,
        "profile_name": prof["name"],
        "version_name": ver["version"],
        "cert_type": ct["cert_type"],
        "reason": reason,
    }


@app.get("/help/", response_class=HTMLResponse)
async def help_page(request: Request):
    return templates.TemplateResponse(
        request,
        "help.html",
        {"root_path": _root_prefix(request)},
    )
