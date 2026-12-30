#!/usr/bin/env sh
set -eu

NM_DIR="${1:-node_modules}"
STATIC_DIR="${2:-profiles/static}"
VENDOR_DIR="${STATIC_DIR}/vendor"

mkdir -p "$VENDOR_DIR"

cp -f "${NM_DIR}/dropzone/dist/min/dropzone.min.js" "${STATIC_DIR}/dropzone.js"
cp -f "${NM_DIR}/jquery/dist/jquery.min.js" "${VENDOR_DIR}/jquery.min.js"
cp -f "${NM_DIR}/popper.js/dist/umd/popper.min.js" "${VENDOR_DIR}/popper.min.js"
cp -f "${NM_DIR}/bootstrap/dist/css/bootstrap.min.css" "${VENDOR_DIR}/bootstrap.min.css"
cp -f "${NM_DIR}/bootstrap/dist/js/bootstrap.min.js" "${VENDOR_DIR}/bootstrap.min.js"
cp -f "${NM_DIR}/pdfmake/build/pdfmake.min.js" "${VENDOR_DIR}/pdfmake.min.js"
cp -f "${NM_DIR}/pdfmake/build/vfs_fonts.js" "${VENDOR_DIR}/vfs_fonts.js"
cp -f "${NM_DIR}/swagger-ui-dist/swagger-ui-bundle.js" "${VENDOR_DIR}/swagger-ui-bundle.js"
cp -f "${NM_DIR}/swagger-ui-dist/swagger-ui.css" "${VENDOR_DIR}/swagger-ui.css"

cat "${NM_DIR}/datatables.net-bs4/css/dataTables.bootstrap4.min.css" > "${VENDOR_DIR}/datatables.min.css"
cat \
  "${NM_DIR}/datatables.net/js/jquery.dataTables.min.js" \
  "${NM_DIR}/datatables.net-bs4/js/dataTables.bootstrap4.min.js" \
  "${NM_DIR}/datatables.net-buttons/js/dataTables.buttons.min.js" \
  "${NM_DIR}/datatables.net-buttons-bs4/js/buttons.bootstrap4.min.js" \
  "${NM_DIR}/datatables.net-buttons/js/buttons.html5.min.js" \
  > "${VENDOR_DIR}/datatables.min.js"
