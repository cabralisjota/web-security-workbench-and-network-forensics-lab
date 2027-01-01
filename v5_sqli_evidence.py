
import json
from pathlib import Path

REPORT = (
    Path(__file__).resolve().parent
    / "validation/sqli_training_channels.json"
)

def render_sqli_development_panel():

    unavailable = """
    <div class="card">
    <h2>SQL injection benchmark evidence</h2>
    <p>Development evidence unavailable.</p>
    <p>No detection or safety conclusion can be drawn.</p>
    </div>
    """

    try:
        report = json.loads(REPORT.read_text())

        if report["packet"] != "8A":
            return unavailable

        metrics = report["metrics_by_channel"]

        p = metrics["passive_http"]
        a = metrics["application_side"]

        ptp, pfn, pfp, ptn = (
            int(p[k]) for k in ("tp", "fn", "fp", "tn")
        )

        atp, afn, afp, atn = (
            int(a[k]) for k in ("tp", "fn", "fp", "tn")
        )

        interval = report["application_recall_interval"]

        lower = float(interval["lower"]) * 100
        upper = float(interval["upper"]) * 100

    except (OSError, ValueError, KeyError, TypeError):
        return unavailable

    return f"""
    <div class="card feature-card"
         id="sqli-development-evidence">

      <h2>SQL injection - OWASP development evidence</h2>

      <p class="hint">
        Recorded local benchmark results.
        Not a scan of your website.
      </p>

      <h3>Passive HTTP channel</h3>

      <p>
        <strong>{ptp}/{ptp + pfn}</strong>
        vulnerable cases flagged.
        False positives: {pfp}/{pfp + ptn}.
      </p>

      <p>
        Generic server errors do not establish SQL injection.
      </p>

      <h3>Cooperative application-side channel</h3>

      <p>
        <strong>{atp}/{atp + afn}</strong>
        vulnerable cases flagged.
        False positives: {afp}/{afp + atn}.
      </p>

      <p class="hint">
        Development-set result.
        Nominal 95% interval: {lower:.2f}-{upper:.2f}%.
        Held-out validation pending.
      </p>

      <p>
        <strong>Cooperation required.</strong>
        This channel runs only when trusted application-side
        observations are available.
        Otherwise it is not run.
      </p>

      <p>
        Absence of an exception is not evidence of safety.
        Indicators require analyst review.
        No automatic vulnerability confirmations.
      </p>

      <p class="hint">
        Separate evidence channels.
        Independent accuracy validation remains pending.
      </p>

    </div>
    """
