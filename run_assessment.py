import argparse
import json
import sys

from pathlib import Path
from core.assessment import Assessment


def main():

    parser = argparse.ArgumentParser(
        description="Workbench 6.2 authorized website assessment"
    )

    parser.add_argument("--scope", required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    try:

        document = json.loads(
            Path(args.scope).read_text()
        )

        if document.get("mode") != "website_assessment":
            raise ValueError(
                "Website assessment scope required"
            )

        if document.get("max_requests") != 1:
            raise ValueError(
                "This release permits one request per assessment"
            )

        assessment = Assessment(
            document, args.output
        )

        report = assessment.run_one(
            args.url, "GET"
        )

        print("\n===== WORKBENCH ASSESSMENT =====")
        print("HTTP status:", report["response_status"])
        print("Evidence ID:", report["evidence_id"])
        print("SHA-256:", report["evidence_sha256"])

        print(
            "Audit events:",
            report["audit"]["checkpoint"]["count"]
        )

        print(
            "Audit head:",
            report["audit"]["checkpoint"]["head"]
        )

        print("Findings:", len(report["findings"]))

        for finding in report["findings"]:

            print(
                finding["state"],
                "|",
                finding["title"]
            )

        print(
            "Report:",
            Path(args.output) / "report.json"
        )

        print("ASSESSMENT COMPLETE")

        return 0

    except Exception as exc:

        print(
            "Assessment stopped:",
            type(exc).__name__
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())
