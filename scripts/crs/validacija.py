# -*- coding: utf-8 -*-
"""
Validacija Layer 7 aplikativnih napada (XSS, SQL Injection) na osnovu
Zeek HTTP logova iz foldera DATA/XSS i DATA/injection.
Korišćenje: regex patterni + heuristika. Na kraju: izveštaj validnosti dataseta.
"""

import re
import os
import glob
import logging
from urllib.parse import unquote
from collections import defaultdict

# Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# =============================================================================
# REGEX PATTERNI - SAMO LAYER 7 EXPLOITI
# =============================================================================

# XSS: script tagovi, event handleri, javascript:, alert, document.cookie, itd.
XSS_PATTERN = re.compile(
    r"(<script[\s>]|</script>|javascript:|onerror\s*=|onload\s*=|onclick\s*=|"
    r"onmouseover\s*=|onfocus\s*=|on\w+\s*=|<img\s+src\s*=|alert\s*\(|eval\s*\(|"
    r"document\.cookie|document\.write|fromCharCode\s*\()",
    re.IGNORECASE
)

# HTML tagovi u payload-u (dopunska provera)
GENERIC_TAG_PATTERN = re.compile(r"[<>]")

# Charcode: niz decimalnih kodova (npr. 37,51,99 za %3c)
CHARCODE_PATTERN = re.compile(r"(?:(?:\d{2,3},){2,}\d{2,3})")

# SQL Injection: UNION SELECT, ORDER BY, komentari, or 1=1, itd.
SQLI_PATTERN = re.compile(
    r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|\binsert\b.*\binto\b|"
    r"\bupdate\b.*\bset\b|\bdelete\b.*\bfrom\b|\bdrop\b.*\btable\b|"
    r"\border\s+by\b|\bgroup\s+by\b|--\s*$|#|\/\*|\*\/|"
    r"'.*or.*'.*=.*'|\".*or.*\".*=.*\"|"
    r"\bor\b\s+1\s*=\s*1|\band\b\s+1\s*=\s*1|%27|%22|0x[0-9a-f]+|"
    r"\bwaitfor\b.*\bdelay\b|\bbenchmark\b\s*\(|\bsleep\s*\(|"
    r"\binformation_schema\b|\bsysobjects\b|\binto\s+outfile\b)",
    re.IGNORECASE
)

# =============================================================================
# LISTE ALATA ZA HEURISTIKU (User-Agent) - SEKUNDARNA PROVERA
# =============================================================================

SQLI_TOOLS = [
    'sqlmap', 'havij', 'sqlninja', 'bsqlbf', 'sql power injector',
    'the mole', 'pangolin', 'nosqlmap', 'jsql', 'sqlsus', 'bbqsql', 'kudzu'
]

# =============================================================================
# DETEKCIJA XSS
# =============================================================================

def decode_charcode_sequence(seq):
    """Decode comma-separated decimal charcode (npr. 37,51,99 -> %3c)."""
    try:
        parts = [int(x.strip()) for x in seq.split(',') if x.strip().isdigit()]
        return ''.join(chr(c) if 0 <= c <= 0x10FFFF else '' for c in parts)
    except (ValueError, OverflowError):
        return ''


def detect_xss(row):
    """
    XSS detekcija: URI + user_agent. Provera regex patterna i charcode dekodovanja.
    Layer 7 exploit - malicious payload vidljiv u jednom HTTP request-u.
    """
    uri_raw = str(row.get('uri', '') or '')
    ua_raw = str(row.get('user_agent', '') or '')

    if uri_raw in ('-', '', 'nan', 'None') and ua_raw in ('-', '', 'nan', 'None'):
        return False

    uri = unquote(unquote(uri_raw))
    ua = unquote(unquote(ua_raw))
    combined = uri + ' ' + ua

    # Striktno: < ili > u URI (HTML injection indikator)
    if '<' in uri or '>' in uri:
        return True

    # XSS pattern u URI ili UA
    if XSS_PATTERN.search(uri) or XSS_PATTERN.search(ua):
        return True

    # Charcode u URI (često XSS encoding)
    for match in CHARCODE_PATTERN.findall(combined):
        decoded = decode_charcode_sequence(match)
        if not decoded:
            continue
        double = unquote(decoded)
        if '<' in decoded or '>' in decoded or '<' in double or '>' in double:
            return True
        if XSS_PATTERN.search(decoded) or XSS_PATTERN.search(double):
            return True

    # Generic tag + maliciozne reči
    if (GENERIC_TAG_PATTERN.search(uri) or GENERIC_TAG_PATTERN.search(ua)):
        if any(k in combined.lower() for k in ['script', 'onerror', 'onload', 'javascript', 'alert', 'img src']):
            return True

    # Heuristika: User-Agent "hacking" u kontekstu XSS (ToN-IoT)
    if 'hacking' in ua.lower() and (CHARCODE_PATTERN.search(uri) or '<' in uri or '>' in uri or 'script' in uri.lower()):
        return True

    return False


# =============================================================================
# DETEKCIJA SQL INJECTION
# =============================================================================

def detect_sqli(row):
    """
    SQL Injection: URI + user_agent, regex + lista alata (sqlmap, itd.).
    Layer 7 exploit - malicious SQL payload vidljiv u jednom HTTP request-u.
    """
    uri_raw = str(row.get('uri', '') or '')
    ua_raw = str(row.get('user_agent', '') or '')

    if uri_raw in ('-', '', 'nan', 'None') and ua_raw in ('-', '', 'nan', 'None'):
        return False

    uri = unquote(unquote(uri_raw))
    ua = unquote(unquote(ua_raw))
    ua_lower = ua.lower()

    # PRIMARNA DETEKCIJA: SQL pattern u payload-u
    if SQLI_PATTERN.search(uri) or SQLI_PATTERN.search(ua):
        return True

    # SEKUNDARNA DETEKCIJA: Poznati SQLi alati u User-Agent
    # (samo ako postoji i URI - ne samo tool signature)
    if any(tool in ua_lower for tool in SQLI_TOOLS):
        if uri_raw not in ('-', '', 'nan', 'None'):
            return True

    return False


# =============================================================================
# PARSIRANJE ZEEK HTTP LOGOVA
# =============================================================================

def parse_zeek_http_log(filepath):
    """
    Čita Zeek/Bro http.log. Preskače # linije, iz #fields uzima zaglavlje.
    Vraća listu dict-ova (jedan red = jedan flow).
    """
    rows = []
    fieldnames = []
    separator = '\t'

    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.rstrip('\n\r')
            if not line:
                continue
            if line.startswith('#separator'):
                # separator \x09 -> tab
                if '\\x09' in line or '\\t' in line:
                    separator = '\t'
                continue
            if line.startswith('#fields'):
                # #fields	ts	uid	id.orig_h	...
                parts = line.split(separator)
                if len(parts) >= 2:
                    fieldnames = parts[1:]
                continue
            if line.startswith('#'):
                continue
            # Red sa podacima
            parts = line.split(separator)
            if not fieldnames or len(parts) != len(fieldnames):
                # Ponekad broj kolona ne odgovara (npr. set ili vector); pokušaj mapirati koliko ima
                if fieldnames and len(parts) >= len(fieldnames):
                    parts = parts[:len(fieldnames)]
                elif fieldnames:
                    continue
            if fieldnames:
                row = dict(zip(fieldnames, parts))
                # Normalizuj imena za naš kod (Zeek koristi id.orig_h, user_agent itd.)
                if 'user_agent' not in row and 'User-Agent' in row:
                    row['user_agent'] = row['User-Agent']
                rows.append(row)

    return rows


def get_expected_label_from_folder(folder_name):
    """Mapira ime foldera na očekivani tip napada."""
    f = folder_name.lower()
    if f == 'xss':
        return 'xss'
    if f in ('injection', 'sqli', 'sql_injection'):
        return 'sql_injection'
    if f == 'benign':
        return 'benign'
    return 'unknown'


# =============================================================================
# DODELJIVANJE DETEKTOVANOG TIPA I VALIDACIJA
# =============================================================================

def get_detected_label(row):
    """
    Za jedan flow odredi detektovani tip: xss, sql_injection ili benign.
    Prioritet: XSS > SQLi (da ne bi jedan flow bio označen dvaput).
    """
    if detect_xss(row):
        return 'xss'
    if detect_sqli(row):
        return 'sql_injection'
    return 'benign'


def is_valid_flow(detected_label, expected_label):
    """Flow je validan ako se detektovani tip poklapa sa očekivanim (iz foldera)."""
    if expected_label == 'unknown':
        return False
    return detected_label == expected_label


# =============================================================================
# GLAVNA OBRADA: DATA/XSS, DATA/injection
# =============================================================================

def collect_log_files(data_root, one_per_folder=False, only_filename=None):
    """
    Skuplja *.log fajlove iz DATA/XSS i DATA/injection.
    - one_per_folder: ako True, u svakom folderu uzima samo jedan fajl (prvi po imenu).
    - only_filename: ako nije None (npr. "http1.log"), u svakom folderu uzima samo taj fajl.
    Vraća: { 'xss': [path1, ...], 'sql_injection': [...] }
    """
    subdirs = ['XSS', 'injection', 'benign']  # Dodat 'benign' folder
    out = defaultdict(list)
    for sub in subdirs:
        folder = os.path.join(data_root, sub)
        if not os.path.isdir(folder):
            logging.warning("Folder ne postoji: %s", folder)
            continue
        logs = glob.glob(os.path.join(folder, '*.log'))
        if only_filename:
            logs = [p for p in logs if os.path.basename(p) == only_filename]
        logs = sorted(logs)
        if one_per_folder and logs:
            logs = [logs[0]]
        key = get_expected_label_from_folder(sub)
        out[key].extend(logs)
    return dict(out)


def process_data_folder(data_dir, output_dir=None, one_per_folder=False, only_filename=None):
    """
    Glavna funkcija: čita logove iz DATA/{XSS,injection},
    primenjuje regex+heuristiku, na kraju prikazuje validnost dataseta.
    - one_per_folder: samo jedan fajl po folderu (brzi test).
    - only_filename: npr. "http1.log" — u svakom folderu samo taj fajl.
    
    Vraća: (stats dict, all_results list)
    """
    data_dir = os.path.abspath(data_dir)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    by_type = collect_log_files(data_dir, one_per_folder=one_per_folder, only_filename=only_filename)
    if not by_type:
        logging.warning("Nema log fajlova u %s (očekivani podfolderi: XSS, injection)", data_dir)
        return None, []

    # Statistika: po tipu napada i ukupno
    stats = {
        'per_type': defaultdict(lambda: {'total': 0, 'valid': 0, 'invalid': 0}),
        'total_flows': 0,
        'total_valid': 0,
        'total_invalid': 0,
    }

    all_results = []
    results_by_type = defaultdict(list)  # za CSV po tipu napada

    for expected_label, file_list in by_type.items():
        logging.info("\n" + "=" * 70)
        logging.info("TIP NAPADA (očekivano): %s | Fajlova: %d", expected_label, len(file_list))

        for filepath in sorted(file_list):
            fname = os.path.basename(filepath)
            try:
                rows = parse_zeek_http_log(filepath)
            except Exception as e:
                logging.error("Greška pri čitanju %s: %s", filepath, e)
                continue

            if not rows:
                logging.info("  %s: 0 zapisa (preskačem)", fname)
                continue

            valid_count = 0
            invalid_count = 0
            file_results = []

            for row in rows:
                detected = get_detected_label(row)
                valid = is_valid_flow(detected, expected_label)
                if valid:
                    valid_count += 1
                else:
                    invalid_count += 1
                file_results.append({
                    **row,
                    'detected_label': detected,
                    'expected_label': expected_label,
                    'is_valid': valid,
                })

            stats['per_type'][expected_label]['total'] += len(rows)
            stats['per_type'][expected_label]['valid'] += valid_count
            stats['per_type'][expected_label]['invalid'] += invalid_count
            stats['total_flows'] += len(rows)
            stats['total_valid'] += valid_count
            stats['total_invalid'] += invalid_count

            pct = (valid_count / len(rows) * 100) if rows else 0
            logging.info("  %s: flows=%d, validno=%d, nevalidno=%d (%.2f%% validno)",
                         fname, len(rows), valid_count, invalid_count, pct)

            all_results.extend(file_results)
            results_by_type[expected_label].extend(file_results)

    # ========== JEDAN CSV PO TIPU NAPADA ==========
    if results_by_type:
        import csv
        csv_dir = output_dir or data_dir
        for attack_type, rows in results_by_type.items():
            if not rows:
                continue
            out_path = os.path.join(csv_dir, f"{attack_type}.csv")
            try:
                with open(out_path, 'w', encoding='utf-8', newline='') as cf:
                    w = csv.DictWriter(cf, fieldnames=list(rows[0].keys()), extrasaction='ignore')
                    w.writeheader()
                    w.writerows(rows)
                logging.info("Sačuvano: %s (%d zapisa)", out_path, len(rows))
            except Exception as e:
                logging.error("Greška pri upisu %s: %s", out_path, e)

    # ========== KONAČNI IZVEŠTAJ VALIDNOSTI ==========
    logging.info("\n" + "=" * 70)
    logging.info("VALIDNOST LAYER 7 DATASETA - ZBIRNI IZVEŠTAJ")
    logging.info("=" * 70)

    for attack_type in ['xss', 'sql_injection', 'benign']:
        if attack_type not in stats['per_type']:
            continue
        t = stats['per_type'][attack_type]
        total = t['total']
        valid = t['valid']
        invalid = t['invalid']
        pct_valid = (valid / total * 100) if total else 0
        pct_invalid = (invalid / total * 100) if total else 0
        logging.info("[%s] Ukupno flow-ova: %d | Validno (zaista %s): %d (%.2f%%) | Nevalidno: %d (%.2f%%)",
                     attack_type.upper(), total, attack_type, valid, pct_valid, invalid, pct_invalid)

    logging.info("-" * 70)
    total = stats['total_flows']
    total_valid = stats['total_valid']
    total_invalid = stats['total_invalid']
    overall_pct = (total_valid / total * 100) if total else 0
    logging.info("UKUPNO: flow-ova=%d | Validno=%d (%.2f%%) | Nevalidno=%d (%.2f%%)",
                 total, total_valid, overall_pct, total_invalid, 100 - overall_pct)
    logging.info("=" * 70)

    return stats, all_results


# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(
        description='Validacija Layer 7 aplikativnih napada (XSS, SQL Injection) iz Zeek HTTP logova.'
    )
    parser.add_argument('--data_dir', default='DATA', help='Korenski folder (DATA) sa podfolderima XSS, injection')
    parser.add_argument('--output_dir', default='', help='Opcioni folder za CSV izlaze po fajlu')
    parser.add_argument(
        '--mode',
        choices=['all', 'one'],
        default='all',
        help='all = svi .log fajlovi u svakom folderu; one = samo jedan fajl po folderu (za brzi test)'
    )
    parser.add_argument(
        '--file',
        default='',
        metavar='IME_FAJLA',
        help='Opciono: obradi samo fajl sa ovim imenom u svakom folderu (npr. http1.log)'
    )
    args = parser.parse_args()

    base = os.path.dirname(os.path.abspath(__file__))
    data_dir = args.data_dir if os.path.isabs(args.data_dir) else os.path.join(base, args.data_dir)
    output_dir = args.output_dir or None
    if output_dir and not os.path.isabs(output_dir):
        output_dir = os.path.join(base, output_dir)

    one_per_folder = (args.mode == 'one')
    only_filename = args.file.strip() or None

    logging.info("Data folder: %s", data_dir)
    logging.info("Režim: %s | Fajl (opciono): %s", args.mode, only_filename or "(svi)")
    process_data_folder(data_dir, output_dir, one_per_folder=one_per_folder, only_filename=only_filename)