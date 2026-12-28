# Mini SIEM

A learning project that detects SSH brute-force attempts in auth logs.

## Current rule
5 failed passwords from the same IP within 1 minute.

## Usage
    python3 parser.py path/to/auth.log
