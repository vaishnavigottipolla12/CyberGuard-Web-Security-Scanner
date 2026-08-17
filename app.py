from flask import Flask, render_template, request, send_file

from scanner import scan_website

from database import (
    create_database,
    save_scan,
    get_scan_history,
    get_dashboard_data
)

from report_generator import generate_report


# ========================================
# CREATE FLASK APPLICATION
# ========================================

app = Flask(__name__)


# ========================================
# CREATE DATABASE
# ========================================

create_database()


# ========================================
# HOME PAGE
# ========================================

@app.route("/")
def home():

    return render_template("index.html")


# ========================================
# SCAN WEBSITE
# ========================================

@app.route("/scan", methods=["POST"])
def scan():

    # Get URL from form

    url = request.form.get("url", "").strip()


    # Check if URL is empty

    if not url:

        return render_template(
            "index.html",
            error="Please enter a website URL."
        )


    # ========================================
    # RUN SECURITY SCANNER
    # ========================================

    results = scan_website(url)


    # ========================================
    # DETERMINE HTTPS STATUS
    # ========================================

    if results.get("https"):

        https_status = "Enabled"

    else:

        https_status = "Not Enabled"


    # ========================================
    # SAVE SCAN TO DATABASE
    # ========================================

    save_scan(
        results.get("target", url),
        results.get("score", 0),
        results.get("risk", "UNKNOWN"),
        https_status
    )


    # ========================================
    # DISPLAY RESULTS
    # ========================================

    return render_template(
        "results.html",
        results=results
    )


# ========================================
# SCAN HISTORY
# ========================================

@app.route("/history")
def history():

    scans = get_scan_history()


    return render_template(
        "history.html",
        scans=scans
    )


# ========================================
# DASHBOARD
# ========================================

@app.route("/dashboard")
def dashboard():

    dashboard_data = get_dashboard_data()


    return render_template(
        "dashboard.html",
        data=dashboard_data
    )


# ========================================
# GENERATE PDF REPORT
# ========================================

@app.route("/generate-report", methods=["POST"])
def generate_pdf_report():

    # Get URL from form

    url = request.form.get("url", "").strip()


    # Check URL

    if not url:

        return "Invalid URL", 400


    # ========================================
    # RUN SECURITY SCANNER
    # ========================================

    results = scan_website(url)


    # ========================================
    # PDF FILE NAME
    # ========================================

    filename = "security_report.pdf"


    # ========================================
    # GENERATE PDF
    # ========================================

    generate_report(
        results,
        filename
    )


    # ========================================
    # SEND PDF TO USER
    # ========================================

    return send_file(
        filename,
        as_attachment=True,
        download_name="security_report.pdf"
    )


# ========================================
# RUN APPLICATION
# ========================================

if __name__ == "__main__":

    app.run(
        debug=True
    )