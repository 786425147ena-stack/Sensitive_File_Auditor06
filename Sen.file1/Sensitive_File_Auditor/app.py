from flask import Flask, render_template, request, send_file, flash, redirect, url_for, session
from werkzeug.utils import secure_filename
from io import BytesIO, StringIO
import csv
from scanner import scan_uploaded_files, SUPPORTED_EXTENSIONS

app = Flask(__name__)
app.secret_key = "local-demo-secret-change-before-deployment"
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
LAST_RESULTS = []  # Stored only in this local Python process, not in the browser cookie.

@app.errorhandler(413)
def too_large(_error):
    flash("حجم الطلب أكبر من الحد المسموح (20 MB).", "error")
    return redirect(url_for("index"))

@app.route("/", methods=["GET", "POST"])
def index():
    global LAST_RESULTS
    results, summary, scanned_names = [], None, []
    if request.method == "POST":
        uploads = [f for f in request.files.getlist("files") if f and f.filename]
        if not uploads:
            flash("اختاري ملفاً واحداً على الأقل.", "error")
            return redirect(url_for("index"))
        accepted, rejected = [], []
        for uploaded in uploads:
            name = secure_filename(uploaded.filename) or "uploaded_file"
            suffix = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
            data = uploaded.read()
            if suffix not in SUPPORTED_EXTENSIONS or len(data) > 5 * 1024 * 1024:
                rejected.append(name)
            else:
                accepted.append((name, data))
        if rejected:
            flash("تم تجاهل ملفات غير مدعومة أو أكبر من 5 MB: " + ", ".join(rejected), "warning")
        if not accepted:
            flash("لم يتم العثور على ملفات مدعومة للفحص.", "error")
            return redirect(url_for("index"))
        results, skipped = scan_uploaded_files(accepted)
        scanned_names = [n for n, _ in accepted]
        summary = {"files":len(accepted),"findings":len(results),
                   "high":sum(x["severity"]=="High" for x in results),
                   "medium":sum(x["severity"]=="Medium" for x in results),
                   "low":sum(x["severity"]=="Low" for x in results),"skipped":skipped}
        LAST_RESULTS = results
    return render_template("index.html", results=results, summary=summary,
                           scanned_names=scanned_names, supported=", ".join(sorted(SUPPORTED_EXTENSIONS)))

@app.route("/download-report")
def download_report():
    results = LAST_RESULTS
    if results is None:
        flash("اعملي فحصاً أولاً لتنزيل التقرير.", "error")
        return redirect(url_for("index"))
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["File", "Line", "Type", "Severity", "Detected value", "Context"])
    for x in results:
        writer.writerow([x["file"],x["line"],x["type"],x["severity"],x["value"],x["context"]])
    data = BytesIO(output.getvalue().encode("utf-8-sig")); data.seek(0)
    return send_file(data,mimetype="text/csv",as_attachment=True,download_name="sensitive_file_audit_report.csv")

if __name__ == "__main__":
    # Local-only educational server. Do not expose this development server publicly.
    app.run(host="127.0.0.1", port=5000, debug=False)
