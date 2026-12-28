# Final report source and PDF

- `final_report.md` is the editable report content.
- `VulnDesk_Final_Report.pdf` is the rendered report with the ER appendix on a landscape A3 page.
- `figures/` contains the actual M8 Chromium fixture screenshots (desktop/mobile), the full ER diagram rendered from the checked-in DOT, and the normalized benchmark comparison chart.
- The report is intentionally explicit that the M10 Windows fresh-volume check, actual local ZIP construction and recorded demo are pending until owner acceptance. Update the relevant actual results after that run; do not report unexecuted steps as passing.

The PDF is already generated. Optional rebuilding uses Python with ReportLab and matplotlib in a separate document environment: `python scripts/build_report.py`. These are not required by the web application or the Docker test image. If rebuilding, review all pages and ensure the report and source are committed before creating the submission ZIP.
