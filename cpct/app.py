import json
import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from fpkilint.cert_utils import parse_certificate
from fpkilint.html_output import analyze_certificate

BASE_DIR = Path(__file__).resolve().parent
PROFILES_JSON = BASE_DIR / "profiles" / "profiles.json"
TEMPLATES_DIR = BASE_DIR / "profiles" / "templates"
STATIC_DIR = BASE_DIR / "profiles" / "static"

ROOT_PATH = os.environ.get("ROOT_PATH", "").rstrip("/")

app = FastAPI(
    title="FPKI Certificate Linter",
    root_path=ROOT_PATH,
    docs_url=None,
)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.get("/static/{file_path:path}")
async def serve_static(file_path: str):
    target = (STATIC_DIR / file_path).resolve()
    if not target.is_relative_to(STATIC_DIR.resolve()) or not target.is_file():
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


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(
        request,
        "upload.html",
        {
            "profiles": _load_profiles_text(),
            "root_path": _root_prefix(request),
        },
    )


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

    return templates.TemplateResponse(
        request,
        "result.html",
        {
            "rows": rows,
            "type": cert_type,
            "string": string,
            "url": url,
            "short_name": short_name,
            "root_path": _root_prefix(request),
        },
    )


@app.post("/api/lint")
async def api_lint(
    file: UploadFile = File(...),
    profile: int = Form(0),
    version: int = Form(0),
    type: int = Form(0),
):
    raw = await file.read()
    try:
        cert = parse_certificate(raw)
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": f"File could not be parsed: {exc}"})

    data = json.loads(_load_profiles_text())
    try:
        template = data["profiles"][profile]["versions"][version]["cert_types"][type]["template"]
    except Exception:
        return JSONResponse(status_code=400, content={"error": "Invalid profile/version/type index"})

    rows, cert_type, policy_str, url, short_name = analyze_certificate(cert, template)
    return {
        "short_name": short_name,
        "policy": policy_str,
        "profile": cert_type,
        "url": url,
        "rows": rows,
    }


@app.get("/help/", response_class=HTMLResponse)
async def help_page(request: Request):
    return templates.TemplateResponse(
        request,
        "help.html",
        {"root_path": _root_prefix(request)},
    )
