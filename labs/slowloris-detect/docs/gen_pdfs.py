#!/usr/bin/env python3
"""Generate student manual and report PDFs without pdflatex (fpdf2)."""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "..", "..", "..", ".pdfgen"))

from fpdf import FPDF  # noqa: E402


class Manual(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.cell(0, 8, "Labtainers", align="L")
        self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, str(self.page_no()), align="C")

    def h1(self, text):
        self.set_font("Helvetica", "B", 16)
        self.multi_cell(0, 8, text)
        self.ln(2)

    def h2(self, text):
        self.set_font("Helvetica", "B", 12)
        self.ln(3)
        self.multi_cell(0, 7, text)
        self.ln(1)

    def body(self, text):
        self.set_font("Helvetica", "", 11)
        self.multi_cell(0, 5.5, text)
        self.ln(1)

    def mono(self, text):
        self.set_font("Courier", "", 9)
        self.multi_cell(0, 4.5, text)
        self.ln(1)


def student_pdf(path):
    pdf = Manual()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    pdf.h1("Detecting the Slowloris Low-and-Slow HTTP DoS Attack")
    pdf.body(
        "This laboratory explores an application-layer, low-and-slow denial-of-service "
        "attack known as Slowloris, and asks you to detect and mitigate it without "
        "cutting off legitimate slow clients."
    )
    pdf.body(
        "Developed for Labtainers by Halil Hilmi Cakanel and Emin Sak. "
        "Start the lab with: labtainer slowloris-detect"
    )

    pdf.h2("1. Learning objectives")
    pdf.body(
        "- Explain how Slowloris exhausts a prefork HTTP server's connection pool at low bandwidth.\n"
        "- Distinguish malicious incomplete requests from honest-but-slow complete requests.\n"
        "- Measure availability before, during, and after an attack.\n"
        "- Configure a connection-state detector from observed concurrency and timing.\n"
        "- Apply a request timeout and per-source connection limit, and verify recovery."
    )

    pdf.h2("2. Threat model")
    pdf.body(
        "Protected system: Apache prefork with a small worker pool.\n"
        "Attacker: one unprivileged host on the client network; many connections to TCP/80; "
        "no spoofing; no root on the victim.\n"
        "Goal: degrade availability while staying low-bandwidth.\n"
        "Defender: you operate the monitor and victim; you see timing and concurrency, not intent."
    )

    pdf.h2("3. Topology")
    pdf.mono(
        "CLIENT_NET 172.25.1.0/24                 SERVER_NET 172.25.2.0/24\n"
        "attacker 172.25.1.20  ---\\\n"
        "                          +-- monitor 172.25.1.1 / 172.25.2.1 -- victim 172.25.2.10:80\n"
        "benign-gen 172.25.1.30 --/\n"
        "\n"
        "monitor runs detector.py and forwards traffic between the two networks."
    )

    pdf.h2("4. Tasks")
    pdf.body("Task 1 - Baseline. On benign-gen:")
    pdf.mono("python3 ~/clients.py baseline")
    pdf.body(
        "Most requests should succeed. On victim, inspect workers with "
        "curl http://127.0.0.1/server-status?auto and ss."
    )
    pdf.body(
        "Question 1: What overall success rate did you observe at baseline?"
    )

    pdf.body(
        "Task 2 - Detector. On monitor, create ~/detector.conf with integer lines "
        "conc_threshold=... and slow_seconds=... chosen from measurements. Then:"
    )
    pdf.mono("sudo python3 ~/detector.py")

    pdf.body("Task 3 - Attack. On attacker:")
    pdf.mono("python3 ~/slowloris.py")
    pdf.body("On benign-gen:")
    pdf.mono("python3 ~/clients.py during")
    pdf.body(
        "Question 2: Did availability degrade? By how much for fast vs honest-slow?\n"
        "Question 3: Which source did the detector label, and why might honest-slow look similar?\n"
        "Question 4: What conc_threshold did you choose, and what measurements justified it?"
    )

    pdf.body("Task 4 - Defense. On victim:")
    pdf.mono("bash ~/mitigate_on.sh")
    pdf.body("On benign-gen:")
    pdf.mono("python3 ~/clients.py after")
    pdf.body(
        "Question 5: Did fast and honest-slow recover? If only fast recovered, "
        "what does that imply about the defense?"
    )

    pdf.body("Task 5 - Analyze and check:")
    pdf.mono("python3 ~/analyze.py\ncheckwork\nstoplab")

    pdf.h2("5. Ethics")
    pdf.body(
        "Perform this attack only inside the isolated Labtainers environment. "
        "Do not point the Slowloris client at any external host."
    )
    pdf.output(path)


def report_pdf(path):
    pdf = Manual()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    pdf.h1("Detecting the Slowloris Low-and-Slow HTTP DoS Attack")
    pdf.body("A Reusable Labtainers Laboratory")
    pdf.body("Halil Hilmi Cakanel and Emin Sak")

    sections = [
        ("1. Introduction",
         "Volumetric DoS defenses look for high rates. Slowloris opens many connections and "
         "withholds the terminating blank line of each HTTP request. Prefork servers park a "
         "worker per connection until legitimate clients fail. This project packages the "
         "scenario as a reusable Labtainers laboratory with attack, benign traffic, detection, "
         "defense, parameterization, and automated assessment."),
        ("2. Security Problem",
         "The property at stake is availability. Failure is worker exhaustion, not congestion. "
         "L3/L4 filters that allow TCP/80 cannot separate Slowloris from ordinary clients. "
         "Detection must use concurrency and header-phase duration without punishing "
         "honest-but-slow clients that do complete their requests."),
        ("3. Threat Model",
         "Protected system: Apache prefork availability. Attacker: one on-path client; many "
         "connections; control of request completeness/timing; no spoofing or root on victim. "
         "Objective: degrade legitimate success rate at low bandwidth. Defender sees connection "
         "metadata and timing, not intent."),
        ("4. Laboratory Architecture",
         "Four containers, two networks. Clients on CLIENT_NET (172.25.1.0/24) reach the victim "
         "on SERVER_NET (172.25.2.0/24) only through the dual-homed monitor. The monitor enables "
         "ip_forward and sniffs its server-side NIC so detector.py observes the same traffic the "
         "victim receives. Addresses: attacker .20, benign-gen .30, monitor .1/.1, victim .10."),
        ("5. Attack Implementation",
         "slowloris.py is original socket code. It opens NUM_CONNECTIONS incomplete requests and "
         "drips a header every DRIP_INTERVAL seconds, reopening reclaimed sockets. Both values "
         "are individualized by parameter.config. The client contacts only 172.25.2.10."),
        ("6. Detection and Defense",
         "detector.py tracks incomplete connections per source. DETECTED requires concurrency "
         "above conc_threshold and age above slow_seconds; completing sources are labelled "
         "BENIGN. Thresholds are written by the student into detector.conf. mitigate_on.sh "
         "enables mod_reqtimeout (header=8-20, MinRate=1) and connlimit-above 12, so honest-slow "
         "survives while incomplete sockets and pool-filling sources do not."),
        ("7. Experimental Methodology",
         "Questions: distinguish Slowloris from honest-slow; detection delay; legitimate success "
         "before/during/after; sensitivity to intensity; false positives under bad thresholds. "
         "Metrics: success rates, delay, TP/FP/TN/FN, Precision/Recall/F1. Author sweeps vary N "
         "and drip; see eval/results.csv."),
        ("8. Results",
         "With N=30..90, during-phase fast success falls from ~18% to ~2.5%; after mitigation "
         "fast success returns above ~91% and honest-slow above ~88%. Detection delay is a few "
         "seconds. Correct thresholds yield TP=1, FP=0. A threshold of 5 produces FP; a "
         "threshold of 100 produces FN."),
        ("9. Discussion and Limitations",
         "Prefork-specific; single attacker IP; cleartext HTTP; Docker is a teaching abstraction. "
         "An optional HAProxy extension compares edge stick-table limits with backend timeouts "
         "without affecting core graded goals."),
        ("10. Conclusion",
         "slowloris-detect is a complete, reproducible teaching laboratory for application-layer "
         "low-and-slow DoS, suitable for future Network Security course offerings."),
        ("Ethics",
         "All attacks remain inside the isolated Labtainers environment. No external systems "
         "are targeted."),
    ]
    for title, text in sections:
        pdf.h2(title)
        pdf.body(text)
    pdf.output(path)


if __name__ == "__main__":
    student_pdf(os.path.join(ROOT, "slowloris-detect.pdf"))
    report_pdf(os.path.join(ROOT, "report.pdf"))
    print("wrote slowloris-detect.pdf and report.pdf")
