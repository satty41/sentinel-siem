# Sentinel SIEM — Lightweight Security Information and Event Management Platform

Sentinel SIEM is a lightweight **Security Information and Event Management (SIEM)** platform designed to simulate real-world SOC (Security Operations Center) workflows.

It demonstrates **log ingestion, detection engineering, correlation rules, and real-time dashboard monitoring** using a modern web-based interface.

---

## Overview

Sentinel SIEM provides a simplified implementation of how modern SIEM platforms operate.

The system ingests security logs, applies detection rules, correlates suspicious activity, and visualizes incidents through a SOC-style dashboard.

This project is designed for **cybersecurity learning, detection engineering experimentation, and blue-team portfolio demonstration.**

---

## Key Features

### Log Parsing Engine

* Parses logs from common formats:

  * Syslog
  * Linux auth logs
  * JSON logs
  * Apache logs
  * Windows event style logs
* Extracts:

  * timestamps
  * source IP
  * severity
  * ev
 
  * ## Architecture
                +-------------------+
                |   Security Logs   |
                |  (Syslog / Auth)  |
                +---------+---------+
                          |
                          v
                +-------------------+
                |     Log Parser     |
                |  Regex Extraction  |
                +---------+---------+
                          |
                          v
                +-------------------+
                |  Detection Rules   |
                |  MITRE ATT&CK Map  |
                +---------+---------+
                          |
                          v
                +-------------------+
                | Correlation Engine |
                | Attack Chain Logic |
                +---------+---------+
                          |
                          v
                +-------------------+
                | Incident Generator |
                +---------+---------+
                          |
                          v
                +-------------------+
                |   WebSocket API    |
                +---------+---------+
                          |
                          v
                +-------------------+
                |   SOC Dashboard    |
                |   (Frontend UI)    |
                +-------------------+
