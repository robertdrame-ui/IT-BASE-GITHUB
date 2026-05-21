#!/usr/bin/env python3
"""
HPE AHS Log Analyzer v2 — Format ABJR
Analyse le fichier .ahs et génère un rapport HTML complet et interactif.

Usage:
    python3 ahs_analyzer_v2.py <fichier.ahs> [--output rapport.html] [--lang fr|en]

Améliorations par rapport à la version originale:
    - Interface UI/UX modernisée avec thème clair/sombre
    - Timeline interactive des événements
    - Export CSV/JSON des logs
    - Recherche full-text avancée avec highlights
    - Statistiques enrichies (top erreurs, tendances)
    - Support multi-langues (FR/EN)
    - Virtual scrolling pour les grands fichiers
    - Accessibilité améliorée (ARIA, navigation clavier)
    - Graphiques de santé des composants
    - Filtrage multi-critères combinés

Structure ABJR (reverse-engineerée):
    - Outer ABJR header: 16 bytes (magic + version + count)
    - Entry 0: CUST_INFO.DAT (données brutes, no gzip)
    - Entries 1..N: sous-archives ABJR auto-délimitées, payload gzip
      - bcert.pkg  → XML hardware inventory
      - *.zbb      → Black Box iLO (logs binaires + strings ASCII)
"""

import sys
import os
import re
import gzip
import struct
import argparse
import datetime
import json
from pathlib import Path
from xml.etree import ElementTree as ET
from typing import Optional

# ─────────────────────────────────────────────────────────────────────────────
#  CONSTANTES
# ─────────────────────────────────────────────────────────────────────────────
ABJR_MAGIC = b'ABJR'
GZIP_MAGIC  = b'\x1f\x8b'

# Patterns de sévérité (dans les messages iLO)
SEV_CRIT_RE = re.compile(
    r'Physical drive failure|Drive failure imminent|FAILED.*drive|'
    r'array.*fail|UNCORRECTABLE|correctable memory error.*threshold|'
    r'thermal.*critical|power.*fault|controller.*fail|cpu.*fault|'
    r'FAILED: OFA Header|ofa_check_failed_drives.*present=[^0]|'
    r'hardware error|machine check|PCIe.*error|I/O error',
    re.I
)
SEV_WARN_RE = re.compile(
    r'Survival Mode|DEGRADED|threshold.*warning|'
    r'temperature.*warn|predictive.*fail|ECC.*warn|'
    r'Cache battery.*missing|voltage.*warn|fan.*warn|'
    r'FAILED: GB cap|FAILED: Read persistent|pldm\[err\]|'
    r'retry|timeout|retrained|corrected error',
    re.I
)
SEV_OK_RE = re.compile(
    r'\bPASSED\b|ROM.*flashed|CPLD.*success|firmware.*success|'
    r'rebuild.*complet|cache.*charged|initialized.*success|'
    r'recovered|cleared|resolved',
    re.I
)

# Catégories hardware pour regrouper les événements
CATEGORIES = {
    'Storage':    re.compile(r'drive|raid|array|bay|port|sas|nvme|ssd|hdd|cpld|rom.*flash|rebuild|logical drive|physical drive', re.I),
    'Memory':     re.compile(r'memory|dimm|ddr|ecc|cache|ram|post code.*memory', re.I),
    'Power':      re.compile(r'power|psu|battery|voltage|watt|acpi|redundant power', re.I),
    'Thermal':    re.compile(r'temp|thermal|fan|cooling|celsius|sensor|airflow', re.I),
    'Network':    re.compile(r'nic|network|eth|mac|port.*link|adapter|flexfabric|flexlom|connectivity', re.I),
    'Firmware':   re.compile(r'firmware|bios|uefi|rom|ilo|cpld|flash|microcode|version', re.I),
    'System':     re.compile(r'boot|restart|shutdown|server|system|cpu|processor|watchdog', re.I),
    'Security':   re.compile(r'security|intrusion|chassis|unauthorized|certificate|login|password', re.I),
}

# Traductions
TRANSLATIONS = {
    'fr': {
        'title': 'Analyseur de Logs AHS HPE',
        'subtitle': 'Système Active Health · Format ABJR',
        'status_critical': 'CRITIQUE',
        'status_warning': 'DÉGRADÉ',
        'status_ok': 'NOMINAL',
        'stats_critical': 'Critiques',
        'stats_warning': 'Avertissements',
        'stats_info': 'Informatifs',
        'stats_ok': 'OK / Réparés',
        'section_system': 'Informations système',
        'section_health': 'Santé des composants',
        'section_events': 'Journal des événements',
        'section_files': 'Fichiers extraits',
        'section_timeline': 'Chronologie',
        'filter_all': 'Tous',
        'filter_critical': 'Critiques',
        'filter_warning': 'Avertissements',
        'filter_ok': 'OK',
        'search_placeholder': 'Rechercher dans les logs...',
        'export_csv': 'Exporter CSV',
        'export_json': 'Exporter JSON',
        'theme_light': 'Thème clair',
        'theme_dark': 'Thème sombre',
        'no_events': 'Aucun événement dans cette catégorie',
        'source': 'Source',
        'category': 'Catégorie',
        'time': 'Heure',
        'details': 'Détails',
        'expand': 'Développer',
        'collapse': 'Réduire',
        'health_storage': 'Stockage / RAID',
        'health_memory': 'Mémoire (DIMM)',
        'health_power': 'Alimentation',
        'health_thermal': 'Thermique / Fans',
        'health_network': 'Réseau',
        'health_firmware': 'Firmware (iLO/BIOS/RAID)',
        'health_security': 'Sécurité',
        'generated_on': 'Généré le',
        'file_source': 'Fichier source',
        'total_events': 'événements',
        'showing': 'Affichage',
        'of': 'sur',
        'top_errors': 'Top erreurs récurrentes',
        'events_per_day': 'Événements par jour',
    },
    'en': {
        'title': 'HPE AHS Log Analyzer',
        'subtitle': 'Active Health System · ABJR Format',
        'status_critical': 'CRITICAL',
        'status_warning': 'DEGRADED',
        'status_ok': 'HEALTHY',
        'stats_critical': 'Critical',
        'stats_warning': 'Warnings',
        'stats_info': 'Informational',
        'stats_ok': 'OK / Resolved',
        'section_system': 'System Information',
        'section_health': 'Component Health',
        'section_events': 'Event Log',
        'section_files': 'Extracted Files',
        'section_timeline': 'Timeline',
        'filter_all': 'All',
        'filter_critical': 'Critical',
        'filter_warning': 'Warnings',
        'filter_ok': 'OK',
        'search_placeholder': 'Search logs...',
        'export_csv': 'Export CSV',
        'export_json': 'Export JSON',
        'theme_light': 'Light Theme',
        'theme_dark': 'Dark Theme',
        'no_events': 'No events in this category',
        'source': 'Source',
        'category': 'Category',
        'time': 'Time',
        'details': 'Details',
        'expand': 'Expand',
        'collapse': 'Collapse',
        'health_storage': 'Storage / RAID',
        'health_memory': 'Memory (DIMM)',
        'health_power': 'Power Supply',
        'health_thermal': 'Thermal / Fans',
        'health_network': 'Network',
        'health_firmware': 'Firmware (iLO/BIOS/RAID)',
        'health_security': 'Security',
        'generated_on': 'Generated on',
        'file_source': 'Source file',
        'total_events': 'events',
        'showing': 'Showing',
        'of': 'of',
        'top_errors': 'Top Recurring Errors',
        'events_per_day': 'Events per Day',
    }
}


# ─────────────────────────────────────────────────────────────────────────────
#  PARSER ABJR
# ─────────────────────────────────────────────────────────────────────────────

def find_abjr_offsets(data: bytes) -> list[int]:
    """Trouve tous les offsets des magic ABJR dans le fichier."""
    offsets = []
    pos = 0
    while pos < len(data) - 4:
        if data[pos:pos+4] == ABJR_MAGIC:
            offsets.append(pos)
        pos += 1
    offsets.append(len(data))  # sentinelle
    return offsets


def find_gzip_offset(data: bytes, start: int, end: int) -> int:
    """Trouve le premier magic gzip (1f 8b) dans la fenêtre [start+60 .. start+200]."""
    limit = min(end - start, 250)
    for j in range(60, limit - 1):
        if data[start + j] == 0x1F and data[start + j + 1] == 0x8B:
            return start + j
    return -1


def decode_filename(data: bytes, offset: int) -> str:
    """Décode le nom de fichier (32 bytes null-paddés) à partir de l'offset."""
    raw = data[offset:offset+32]
    return raw.split(b'\x00')[0].decode('ascii', errors='ignore')


def decode_date(data: bytes, offset: int) -> Optional[str]:
    """Décode une date HPE: year(LE16) + month(1B) + day(1B)."""
    if offset + 4 > len(data):
        return None
    yr = struct.unpack_from('<H', data, offset)[0]
    mo = data[offset + 2]
    dy = data[offset + 3]
    if 2000 < yr < 2040 and 1 <= mo <= 12 and 1 <= dy <= 31:
        return f"{yr}-{mo:02d}-{dy:02d}"
    return None


def gunzip_safe(data: bytes, gz_pos: int, end: int) -> Optional[bytes]:
    """Décompresse gzip entre gz_pos et end, retourne None si erreur."""
    try:
        return gzip.decompress(data[gz_pos:end])
    except Exception:
        return None


def extract_printable(data: bytes, min_len: int = 4) -> str:
    """Extrait les caractères imprimables d'un buffer binaire."""
    result = ''
    for b in data:
        if 32 <= b < 127:
            result += chr(b)
        elif b in (9, 10, 13):
            result += ' '
    return re.sub(r'\s+', ' ', result).strip()


# ─────────────────────────────────────────────────────────────────────────────
#  PARSER bcert.pkg (XML hardware inventory)
# ─────────────────────────────────────────────────────────────────────────────

def parse_bcert_xml(xml_bytes: bytes) -> dict:
    """
    Extrait les informations hardware depuis le XML bcert.pkg.
    Retourne un dict avec les champs du serveur.
    """
    try:
        xml_str = xml_bytes.decode('latin1', errors='replace')
    except Exception:
        return {}

    server = {}

    def gv(tag: str) -> Optional[str]:
        """Extrait la valeur du premier tag correspondant."""
        m = re.search(rf'<{tag}>([^<]{{1,200}})</{tag}>', xml_str, re.I)
        return m.group(1).strip() if m else None

    def gv_all(tag: str) -> list[str]:
        """Extrait toutes les valeurs d'un tag."""
        return [m.group(1).strip() for m in re.finditer(rf'<{tag}>([^<]{{1,200}})</{tag}>', xml_str, re.I)]

    # Modèle serveur
    model = gv('ProductName') or gv('BoardName')
    if model and model.upper() not in ('NA', 'N/A', 'NOT AVAILABLE'):
        if not model.startswith('HPE') and not model.startswith('HP'):
            model = 'HPE ' + model.strip()
        server['Modèle'] = model.strip()

    # Numéro de série (du produit principal, pas des sous-composants)
    uuid = gv('UniversalUniqueID')
    if uuid and len(uuid) > 8:
        try:
            decoded = bytes.fromhex(uuid).decode('ascii', errors='ignore')
            if re.match(r'^[A-Z]{2}\d{8}$', decoded.strip()):
                server['Numéro de série'] = decoded.strip()
        except Exception:
            pass

    # SKU / Product ID
    sku = gv('SkuNumber') or gv('ProductId')
    if sku and sku not in ('NA', 'N/A'):
        server['SKU / Part Number'] = sku.strip()

    # Processeurs
    procs = gv_all('Processor')
    if procs:
        unique_procs = list(dict.fromkeys(procs))
        count = len(procs)
        name = unique_procs[0]
        server['Processeur(s)'] = f"{count}x {name}" if count > 1 else name

    cores = gv('Cores')
    speed = gv('Speed')
    if cores and speed:
        server['Cœurs / Fréquence'] = f"{cores} cœurs / {speed}"

    # Cache processeur
    for lvl, tag in [('L1', 'L1Cache'), ('L2', 'L2Cache'), ('L3', 'L3Cache')]:
        v = gv(tag)
        if v and v not in ('NA', 'N/A'):
            server[f'Cache {lvl}'] = v

    # Mémoire — sommer tous les slots
    mem_sizes = gv_all('MemorySize')
    total_mb = 0
    slots = []
    for s in mem_sizes:
        m = re.match(r'(\d+)\s*Mbytes', s)
        if m:
            mb = int(m.group(1))
            if mb > 0:
                total_mb += mb
                slots.append(mb)
    if total_mb > 0:
        server['Mémoire totale'] = f"{total_mb // 1024} GB DDR4"
        server['DIMMs installés'] = f"{len(slots)} modules ({slots[0]//1024} GB chacun)"

    mem_type = gv('MemoryModuleType')
    mem_speed = gv('MemoryModuleSpeed')
    mem_pn = gv('ManufacturerPartNumber')
    if mem_type and mem_speed:
        server['Type mémoire'] = f"{mem_type} @ {mem_speed}"
    if mem_pn and mem_pn != 'NA':
        server['Référence DIMM'] = mem_pn

    # Contrôleurs RAID/Storage
    ctrl_raw = gv_all('ConnectedStorageController')
    if ctrl_raw:
        ctrls = [c.replace('HP Smart Array Controller, Slot ', 'Slot ').strip() for c in ctrl_raw]
        server['Contrôleurs Storage'] = ' · '.join(dict.fromkeys(ctrls))

    # Disques physiques — compter par capacité
    caps = gv_all('Capacity')
    drive_types = gv_all('DriveType')
    if caps:
        from collections import Counter
        cap_count = Counter(c for c in caps if c not in ('NA', 'N/A'))
        parts = []
        for cap, n in cap_count.most_common():
            parts.append(f"{n}x {cap}")
        server['Disques physiques'] = ' + '.join(parts)

    drives_total = gv('ConnectedDrives')
    if drives_total and drives_total != '0':
        server['Nombre total disques'] = drives_total

    # Réseau
    nics = gv_all('Model')
    nic_names = [n for n in nics if re.search(r'Ethernet|NIC|Network|Adapter|FlexFabric|FlexLOM', n, re.I)]
    nic_names = list(dict.fromkeys(nic_names))[:3]
    if nic_names:
        server['Réseau (NIC)'] = ' · '.join(nic_names)

    mac_addrs = gv_all('MACAddress')
    if mac_addrs:
        server['Adresses MAC'] = mac_addrs[0] + (f' (+{len(mac_addrs)-1}...)' if len(mac_addrs) > 1 else '')

    # iLO — chercher dans les sous-éléments
    ilo_model = None
    for m in re.finditer(r'<Model>(Integrated Lights-Out[^<]+)</Model>', xml_str, re.I):
        ilo_model = m.group(1).strip()
        break
    fw_date = gv('FirmwareDate')
    if ilo_model:
        server['iLO (modèle)'] = ilo_model
    if fw_date and fw_date != 'NA':
        server['iLO (date firmware bcert)'] = fw_date

    # BIOS / System ROM
    rom_m = re.search(r'<Name>System ROM</Name>.*?<Version>([^<]+)</Version>', xml_str, re.I | re.S)
    if rom_m:
        server['BIOS / System ROM (bcert)'] = rom_m.group(1).strip()

    # Informations de fabrication
    mfg_date = gv('ManufacturerDate')
    location = gv('Location')
    if mfg_date and mfg_date != 'NA':
        server['Date fabrication'] = mfg_date
    if location and location != 'NA':
        m = re.search(r'Rack=(\w+);Bay=(\w+)', location)
        if m:
            server['Position fabrication'] = f"Rack {m.group(1)}, Bay {m.group(2)}"

    # PCA info
    pca_sn = gv('PCASerialNumber')
    pca_pn = gv('PCAPartNumber')
    if pca_sn and pca_sn not in ('NA', 'N/A'):
        server['PCA Numéro de série'] = pca_sn
    if pca_pn and pca_pn not in ('NA', 'N/A'):
        server['PCA Part Number'] = pca_pn

    return server


# ─────────────────────────────────────────────────────────────────────────────
#  PARSER .zbb (Black Box iLO — logs binaires)
# ─────────────────────────────────────────────────────────────────────────────

def parse_zbb(raw: bytes, zbb_name: str, boot_date: Optional[str] = None) -> list[dict]:
    """
    Extrait les événements loggés depuis un fichier .zbb décompressé.
    Retourne une liste de dicts {sev, time, title, detail, source, category}.
    """
    events = []
    seen = set()

    try:
        txt = raw.decode('latin1', errors='replace')
    except Exception:
        return events

    # ── Détection de l'heure de boot absolue ────────────────────────────────
    boot_abs = None
    m = re.search(r'Host: Time is (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', txt)
    if m:
        boot_abs = m.group(1)
    if not boot_abs and boot_date:
        boot_abs = boot_date

    # ── Extraction des lignes avec timestamp absolu [YYYY-MM-DD HH:MM:SS] ───
    abs_re = re.compile(
        r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*(.{10,300}?)(?=\[(?:\d{4}|\d{2}:)|$)',
        re.S
    )
    for m in abs_re.finditer(txt):
        ts = m.group(1)
        msg = _clean(m.group(2))
        if len(msg) < 10:
            continue
        ev = _make_event(ts, msg, zbb_name, seen)
        if ev:
            events.append(ev)

    # ── Extraction des lignes avec timestamp relatif [HH:MM:SS] ─────────────
    rel_re = re.compile(
        r'\[(\d{2}:\d{2}:\d{2})\]\s*(.{10,300}?)(?=\[\d{2}:\d{2}:\d{2}\]|$)',
        re.S
    )
    for m in rel_re.finditer(txt):
        rel_ts = m.group(1)
        msg = _clean(m.group(2))
        if len(msg) < 10:
            continue
        ts = _resolve_ts(rel_ts, boot_abs)
        ev = _make_event(ts, msg, zbb_name, seen)
        if ev:
            events.append(ev)

    # ── Extraction des strings null-délimitées ──────────────────────────────
    for part in raw.split(b'\x00'):
        try:
            s = part.decode('ascii').strip()
        except Exception:
            continue
        if len(s) < 15 or len(s) > 300:
            continue
        if not re.search(r'[a-zA-Z]{5}', s):
            continue
        if not re.search(
            r'Physical drive|Drive failure|FAILED|PASSED|OFA|CPLD|ROM.*flash|'
            r'Predictive.*fail|Array.*fail|iLO \d v|ProLiant|uefi_rom|BIOS|'
            r'Survival Mode|DEGRADED|correctable|uncorrectable|rebuild|'
            r'Smart Array|P816|P408|temperature.*exceed|Power Mode|'
            r'hardware error|PCIe|I/O error|security|intrusion',
            s, re.I
        ):
            continue
        ev = _make_event('', s, zbb_name, seen)
        if ev:
            events.append(ev)

    return events


def _clean(s: str) -> str:
    """Nettoie un message: retire les bytes non-imprimables, normalise les espaces."""
    clean = ''.join(c if 32 <= ord(c) < 127 else ' ' for c in s)
    return re.sub(r'\s+', ' ', clean).strip()


def _resolve_ts(rel_ts: str, boot_abs: Optional[str]) -> str:
    """Convertit un timestamp relatif HH:MM:SS en absolu si boot_abs est connu."""
    if not boot_abs:
        return rel_ts
    try:
        boot_dt = datetime.datetime.strptime(boot_abs, '%Y-%m-%d %H:%M:%S')
        parts = rel_ts.split(':')
        delta = datetime.timedelta(hours=int(parts[0]), minutes=int(parts[1]), seconds=int(parts[2]))
        return (boot_dt + delta).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return rel_ts


def _classify_sev(msg: str) -> str:
    """Détermine la sévérité d'un message."""
    if SEV_CRIT_RE.search(msg):
        return 'CRITICAL'
    if SEV_WARN_RE.search(msg):
        return 'WARNING'
    if SEV_OK_RE.search(msg):
        return 'OK'
    return 'INFO'


def _classify_category(msg: str) -> str:
    """Détermine la catégorie hardware d'un message."""
    for cat, pattern in CATEGORIES.items():
        if pattern.search(msg):
            return cat
    return 'System'


def _make_event(ts: str, msg: str, source: str, seen: set) -> Optional[dict]:
    """Crée un événement si non dupliqué."""
    key = msg[:70]
    if key in seen:
        return None
    seen.add(key)

    # Filtres: ignorer les lignes purement techniques sans valeur diagnostique
    if re.match(r'^(0x[0-9a-f]+|[0-9a-f]{8,}|\d+\.\d+\.\d+\.\d+)$', msg, re.I):
        return None
    if len(re.sub(r'[^a-zA-Z]', '', msg)) < 5:
        return None

    sev = _classify_sev(msg)
    cat = _classify_category(msg)

    return {
        'sev': sev,
        'time': ts,
        'title': msg[:160],
        'detail': msg,
        'source': source,
        'category': cat,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  PARSING FICHIER AHS COMPLET
# ─────────────────────────────────────────────────────────────────────────────

def parse_ahs(filepath: str, progress_cb=None) -> dict:
    """
    Parse un fichier .ahs HPE (format ABJR) complet.
    Retourne un dict avec server_info, events, health, raw_files, meta.
    """
    def _progress(msg: str):
        if progress_cb:
            progress_cb(msg)
        else:
            print(f"  → {msg}", flush=True)

    _progress(f"Lecture du fichier: {filepath}")
    with open(filepath, 'rb') as f:
        data = f.read()

    file_size = len(data)
    _progress(f"Taille: {file_size / (1024*1024):.1f} MB")

    # Vérification magic
    if data[:4] != ABJR_MAGIC:
        raise ValueError(
            f"Ce fichier n'est pas un fichier AHS HPE valide.\n"
            f"Magic attendu: {ABJR_MAGIC!r}, trouvé: {data[:4]!r}\n"
            "Téléchargez le fichier depuis iLO → Information → Active Health System → Download."
        )

    version = f"{data[4]}.{data[5]}.{data[6]}"
    entry_count = struct.unpack_from('<H', data, 8)[0]
    _progress(f"Format ABJR v{version} — {entry_count} entrées déclarées")

    # Trouver tous les délimiteurs ABJR
    abjr_offsets = find_abjr_offsets(data)
    n_subs = len(abjr_offsets) - 1
    _progress(f"Sous-archives trouvées: {n_subs}")

    server_info = {
        'Fichier source': Path(filepath).name,
        'Taille fichier': f"{file_size / (1024*1024):.1f} MB",
        'Format': f"ABJR v{version}",
        'Sous-archives': str(n_subs),
    }

    # ── Entrée 0 : CUST_INFO.DAT ─────────────────────────────────────────────
    d1 = decode_date(data, 52)
    d2 = decode_date(data, 56)
    if d1: server_info['Période AHS — début'] = d1
    if d2: server_info['Période AHS — fin'] = d2

    cust_raw = data[100 : abjr_offsets[1] if n_subs > 1 else 939]
    cust_str = extract_printable(cust_raw)
    case_m = re.search(r'(JCN\d{6,}|CAS\d{6,})', cust_str)
    if case_m:
        server_info["N° Cas support HPE"] = case_m.group(1)

    # ── Sous-archives 1..N ────────────────────────────────────────────────────
    events = []
    raw_files = []
    bcert_xml = None
    zbb_count = 0
    ok_count = 0

    for i in range(1, n_subs):
        start = abjr_offsets[i]
        end = abjr_offsets[i + 1]
        size = end - start

        fname = decode_filename(data, start + 20)
        date_f = decode_date(data, start + 52)
        date_t = decode_date(data, start + 56)
        ftype = data[start + 16]

        raw_files.append({
            'name': fname,
            'size': size,
            'type': 'gzip' if ftype == 0x01 else 'stored',
            'date_from': date_f or '',
            'date_to': date_t or '',
        })

        # Trouver le gzip
        gz_pos = find_gzip_offset(data, start, end)
        if gz_pos < 0:
            _progress(f"  [{i:2d}/{n_subs-1}] {fname:<35} — pas de gzip (ignoré)")
            continue

        # Décompresser
        payload = gunzip_safe(data, gz_pos, end)
        if payload is None:
            _progress(f"  [{i:2d}/{n_subs-1}] {fname:<35} — erreur décompression")
            continue

        ok_count += 1
        payload_size = len(payload)

        # ── bcert.pkg → XML hardware ─────────────────────────────────────────
        if fname == 'bcert.pkg':
            _progress(f"  [{i:2d}/{n_subs-1}] bcert.pkg — XML hardware ({payload_size//1024} KB décompressé)")
            hw = parse_bcert_xml(payload)
            server_info.update(hw)
            raw_files[-1]['payload_size'] = payload_size
            raw_files[-1]['parsed'] = 'XML hardware inventory (modèle, S/N, CPU, DIMM, disques, NIC)'

        # ── *.zbb → Black Box iLO events ─────────────────────────────────────
        elif fname.endswith('.zbb') or fname.endswith('.bb'):
            zbb_count += 1
            date_hint = None
            dm = re.search(r'(\d{4}-\d{2}-\d{2})', fname)
            if dm:
                date_hint = dm.group(1) + ' 00:00:00'

            zbb_events = parse_zbb(payload, fname, date_hint)
            events.extend(zbb_events)

            crit_n = sum(1 for e in zbb_events if e['sev'] == 'CRITICAL')
            warn_n = sum(1 for e in zbb_events if e['sev'] == 'WARNING')
            _progress(f"  [{i:2d}/{n_subs-1}] {fname:<35} {payload_size//1024:>6} KB → {len(zbb_events):3d} events (C:{crit_n} W:{warn_n})")

            raw_files[-1]['payload_size'] = payload_size
            raw_files[-1]['parsed'] = f'Black Box iLO — {len(zbb_events)} événements extraits'

            # Extraire version iLO et BIOS des événements
            txt = payload.decode('latin1', errors='replace')
            if 'iLO (firmware actuel)' not in server_info:
                m_ilo = re.search(r'iLO \d+\s+v[\d.p]+\s+built on [A-Za-z]+ \d+ \d{4}', txt)
                if m_ilo:
                    server_info['iLO (firmware actuel)'] = m_ilo.group(0).strip()[:80]
            if 'BIOS / System ROM (actuel)' not in server_info:
                m_bios = re.search(r'uefi_rom_version.*?Version:\s*(U\d+\s*v[\d.]+\s*\([^)]+\))', txt, re.I)
                if m_bios:
                    server_info['BIOS / System ROM (actuel)'] = m_bios.group(1).strip()[:60]

        # ── ilo_boot_support / sys_boot_support ───────────────────────────────
        elif 'support' in fname or fname in ('ilo_boot_support.zbb', 'sys_boot_support.zbb'):
            zbb_events = parse_zbb(payload, fname)
            events.extend(zbb_events)
            raw_files[-1]['payload_size'] = payload_size
            raw_files[-1]['parsed'] = f'Log boot iLO — {len(zbb_events)} événements extraits'

        else:
            raw_files[-1]['payload_size'] = payload_size
            raw_files[-1]['parsed'] = 'Binaire (non parsé)'

    _progress(f"Décompression: {ok_count}/{n_subs-1} archives OK")
    _progress(f"Total événements bruts: {len(events)}")

    # ── Déduplication et tri ─────────────────────────────────────────────────
    seen_final = set()
    unique_events = []
    for ev in events:
        key = ev['title'][:60]
        if key not in seen_final:
            seen_final.add(key)
            unique_events.append(ev)

    def sort_key(e):
        order = {'CRITICAL': 0, 'WARNING': 1, 'OK': 2, 'INFO': 3}
        return (order.get(e['sev'], 4), e['time'] or '')
    unique_events.sort(key=sort_key)

    server_info['Événements uniques'] = str(len(unique_events))
    server_info['Fichiers .zbb analysés'] = str(zbb_count)

    _progress(f"Événements uniques: {len(unique_events)}")

    # ── Calcul santé composants ───────────────────────────────────────────────
    health = compute_health(unique_events, server_info)

    # ── Statistiques temporelles ─────────────────────────────────────────────
    timeline_data = compute_timeline(unique_events)
    top_errors = compute_top_errors(unique_events)

    return {
        'server': server_info,
        'events': unique_events,
        'health': health,
        'raw_files': raw_files,
        'timeline': timeline_data,
        'top_errors': top_errors,
        'meta': {
            'generated': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'ahs_file': Path(filepath).name,
            'file_size': file_size,
            'version': version,
        }
    }


# ─────────────────────────────────────────────────────────────────────────────
#  CALCUL DE SANTÉ
# ─────────────────────────────────────────────────────────────────────────────

def compute_health(events: list[dict], server: dict) -> list[dict]:
    """Calcule les jauges de santé par composant basées sur les événements."""

    def component_score(cat: str, keywords: list[str]) -> tuple[int, str]:
        """Retourne (score 0-100, status)."""
        cat_events = [e for e in events if e['category'] == cat or
                      any(re.search(k, e['title'], re.I) for k in keywords)]
        crits = sum(1 for e in cat_events if e['sev'] == 'CRITICAL')
        warns = sum(1 for e in cat_events if e['sev'] == 'WARNING')
        score = max(0, 100 - crits * 30 - warns * 10)
        if crits > 0:
            status = 'critical'
        elif warns > 0:
            status = 'warning'
        else:
            status = 'ok'
        return score, status

    health = []

    s_storage, st_storage = component_score('Storage', ['drive', 'raid', 'array', 'bay'])
    health.append({'label': 'health_storage', 'score': s_storage, 'status': st_storage,
                   'detail': f"{sum(1 for e in events if e['category']=='Storage' and e['sev']=='CRITICAL')} événement(s) critique(s)"})

    s_mem, st_mem = component_score('Memory', ['memory', 'dimm', 'ecc'])
    health.append({'label': 'health_memory', 'score': s_mem, 'status': st_mem,
                   'detail': f"{sum(1 for e in events if e['category']=='Memory' and e['sev']=='CRITICAL')} événement(s) critique(s)"})

    s_pow, st_pow = component_score('Power', ['power', 'psu', 'battery', 'voltage'])
    health.append({'label': 'health_power', 'score': s_pow, 'status': st_pow,
                   'detail': f"{sum(1 for e in events if e['category']=='Power' and e['sev']=='CRITICAL')} événement(s) critique(s)"})

    s_th, st_th = component_score('Thermal', ['temp', 'fan', 'thermal'])
    health.append({'label': 'health_thermal', 'score': s_th, 'status': st_th,
                   'detail': f"{sum(1 for e in events if e['category']=='Thermal' and e['sev']=='WARNING')} avertissement(s)"})

    s_net, st_net = component_score('Network', ['nic', 'network', 'eth', 'link'])
    health.append({'label': 'health_network', 'score': s_net, 'status': st_net,
                   'detail': f"{sum(1 for e in events if e['category']=='Network' and e['sev']=='WARNING')} avertissement(s)"})

    s_fw, st_fw = component_score('Firmware', ['firmware', 'bios', 'ilo', 'rom', 'cpld'])
    has_updates = any(re.search(r'ROM.*flash|firmware.*update|CPLD', e['title'], re.I) for e in events)
    health.append({'label': 'health_firmware', 'score': s_fw, 'status': st_fw,
                   'detail': 'Mises à jour firmware détectées' if has_updates else 'Aucune mise à jour détectée'})

    s_sec, st_sec = component_score('Security', ['security', 'intrusion', 'chassis', 'unauthorized'])
    health.append({'label': 'health_security', 'score': s_sec, 'status': st_sec,
                   'detail': f"{sum(1 for e in events if e['category']=='Security')} événement(s) sécurité"})

    return health


def compute_timeline(events: list[dict]) -> dict:
    """Calcule la distribution des événements par jour."""
    from collections import defaultdict
    daily = defaultdict(lambda: {'critical': 0, 'warning': 0, 'info': 0, 'ok': 0})
    
    for e in events:
        if e['time'] and len(e['time']) >= 10:
            day = e['time'][:10]
            sev_key = {'CRITICAL': 'critical', 'WARNING': 'warning', 'OK': 'ok'}.get(e['sev'], 'info')
            daily[day][sev_key] += 1
    
    sorted_days = sorted(daily.keys())
    return {
        'labels': sorted_days,
        'critical': [daily[d]['critical'] for d in sorted_days],
        'warning': [daily[d]['warning'] for d in sorted_days],
        'info': [daily[d]['info'] for d in sorted_days],
        'ok': [daily[d]['ok'] for d in sorted_days],
    }


def compute_top_errors(events: list[dict], limit: int = 10) -> list[dict]:
    """Identifie les erreurs les plus fréquentes."""
    from collections import Counter
    
    # Normaliser les messages pour le regroupement
    def normalize(msg: str) -> str:
        # Retirer timestamps, IDs variables
        msg = re.sub(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}', '', msg)
        msg = re.sub(r'0x[0-9a-fA-F]+', '0xXX', msg)
        msg = re.sub(r'\b\d+\b', 'N', msg)
        return msg[:80].strip()
    
    error_msgs = []
    for e in events:
        if e['sev'] in ('CRITICAL', 'WARNING'):
            normalized = normalize(e['title'])
            if len(normalized) > 10:
                error_msgs.append({
                    'original': e['title'],
                    'normalized': normalized,
                    'sev': e['sev'],
                    'category': e['category']
                })
    
    # Compter par message normalisé
    counter = Counter(e['normalized'] for e in error_msgs)
    top = counter.most_common(limit)
    
    result = []
    for norm_msg, count in top:
        # Trouver un exemple original
        example = next(e['original'] for e in error_msgs if e['normalized'] == norm_msg)
        sev = next(e['sev'] for e in error_msgs if e['normalized'] == norm_msg)
        cat = next(e['category'] for e in error_msgs if e['normalized'] == norm_msg)
        result.append({
            'message': example[:120],
            'count': count,
            'severity': sev,
            'category': cat
        })
    
    return result


# ─────────────────────────────────────────────────────────────────────────────
#  GÉNÉRATION HTML
# ─────────────────────────────────────────────────────────────────────────────

def generate_html(result: dict, output_path: str, lang: str = 'fr'):
    """Génère le rapport HTML complet depuis les données parsées."""

    t = TRANSLATIONS.get(lang, TRANSLATIONS['fr'])
    
    server = result['server']
    events = result['events']
    health = result['health']
    raw_files = result['raw_files']
    timeline = result['timeline']
    top_errors = result['top_errors']
    meta = result['meta']

    n_crit = sum(1 for e in events if e['sev'] == 'CRITICAL')
    n_warn = sum(1 for e in events if e['sev'] == 'WARNING')
    n_ok = sum(1 for e in events if e['sev'] == 'OK')
    n_info = sum(1 for e in events if e['sev'] == 'INFO')

    if n_crit > 2:
        global_status, global_class = t['status_critical'], 'status-crit'
    elif n_crit > 0 or n_warn > 5:
        global_status, global_class = t['status_warning'], 'status-warn'
    else:
        global_status, global_class = t['status_ok'], 'status-ok'

    serial = server.get('Numéro de série', server.get('Serial Number', '—'))
    model = server.get('Modèle', server.get('Model', 'HPE Server'))

    # ── Sysinfo HTML ────────────────────────────────────────────────────────
    def sysinfo_html(d: dict) -> str:
        rows = ''
        for k, v in d.items():
            rows += f'<div class="si-row"><span class="si-key">{_he(k)}</span><span class="si-val">{_he(str(v))}</span></div>\n'
        return rows

    # ── Events HTML ─────────────────────────────────────────────────────────
    SEV_ICON = {
        'CRITICAL': '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 7v6m0 4h.01" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
        'WARNING': '<svg viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 9v4m0 4h.01" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
        'OK': '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M9 12l2 2 4-4" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
        'INFO': '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 8h.01M12 12v4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
    }

    def events_html(evs: list[dict]) -> str:
        if not evs:
            return f'<div class="empty">{t["no_events"]}</div>'
        parts = []
        for i, e in enumerate(evs):
            sev = e['sev']
            icon = SEV_ICON.get(sev, SEV_ICON['INFO'])
            parts.append(f'''
<div class="ev ev-{sev.lower()}" data-sev="{sev}" data-cat="{e['category']}" data-time="{_he(e['time'] or '')}" tabindex="0" role="button" aria-label="{t['expand']}">
  <div class="ev-head">
    <div class="ev-icon ic-{sev.lower()}" aria-hidden="true">{icon}</div>
    <span class="ev-title">{_he(e['title'][:120])}</span>
    <span class="ev-time">{_he(e['time'][:16] if e['time'] else '—')}</span>
  </div>
  <div class="ev-meta">
    <span class="ev-cat cat-{e['category'].lower()}">{_he(e['category'])}</span>
    <span>{t['source']}: {_he(e['source'])}</span>
  </div>
  <pre class="ev-detail">{_he(e['detail'])}</pre>
</div>''')
        return '\n'.join(parts)

    # ── Health HTML ─────────────────────────────────────────────────────────
    def health_html(hs: list[dict]) -> str:
        parts = []
        for h in hs:
            label = t.get(h['label'], h['label'])
            col = {'ok': '#3fb950', 'warning': '#d29922', 'critical': '#f85149'}[h['status']]
            parts.append(f'''
<div class="health-item">
  <div class="health-head">
    <span class="health-label">{_he(label)}</span>
    <span class="health-score" style="color:{col}">{h['score']}%</span>
  </div>
  <div class="health-bar" role="progressbar" aria-valuenow="{h['score']}" aria-valuemin="0" aria-valuemax="100">
    <div class="health-fill" style="background:{col};width:{h['score']}%"></div>
  </div>
  <div class="health-detail">{_he(h['detail'])}</div>
</div>''')
        return '\n'.join(parts)

    # ── Raw files table ─────────────────────────────────────────────────────
    def raw_table_html(rfs: list[dict]) -> str:
        rows = ''
        for rf in rfs:
            sz_raw = _fmt_bytes(rf['size'])
            sz_dec = _fmt_bytes(rf.get('payload_size', 0)) if rf.get('payload_size') else '—'
            type_badge = f'<span class="badge badge-{rf["type"]}">{rf["type"].upper()}</span>'
            date_range = f"{rf['date_from']} → {rf['date_to']}" if rf['date_from'] else '—'
            rows += f'''<tr>
  <td><code>{_he(rf['name'])}</code></td>
  <td>{type_badge}</td>
  <td>{sz_raw}</td>
  <td>{sz_dec}</td>
  <td>{_he(date_range)}</td>
  <td class="parsed-col">{_he(rf.get('parsed','—'))}</td>
</tr>\n'''
        return rows

    # ── Timeline Chart Data ─────────────────────────────────────────────────
    timeline_json = json.dumps(timeline)
    top_errors_json = json.dumps(top_errors)

    # ── Catégories pour les onglets ─────────────────────────────────────────
    cats = list(CATEGORIES.keys())
    cat_tabs_html = ''
    cat_panels_html = ''
    for cat in cats:
        cat_evs = [e for e in events if e['category'] == cat]
        n = len(cat_evs)
        c = sum(1 for e in cat_evs if e['sev'] == 'CRITICAL')
        w = sum(1 for e in cat_evs if e['sev'] == 'WARNING')
        badge = ''
        if c > 0:
            badge = f'<span class="tab-badge badge-crit" title="{c} critical">{c}</span>'
        elif w > 0:
            badge = f'<span class="tab-badge badge-warn" title="{w} warnings">{w}</span>'
        elif n > 0:
            badge = f'<span class="tab-badge badge-info">{n}</span>'
        cat_tabs_html += f'<button class="tab-btn" onclick="showCat(\'{cat}\')" id="tab-{cat}" role="tab" aria-selected="false">{_he(cat)}{badge}</button>\n'
        cat_panels_html += f'<div class="cat-panel" id="cat-{cat}" role="tabpanel">{events_html(cat_evs)}</div>\n'

    # Encodage des événements pour JS
    events_json = json.dumps([{
        'sev': e['sev'],
        'time': e['time'],
        'title': e['title'],
        'detail': e['detail'],
        'source': e['source'],
        'category': e['category']
    } for e in events], ensure_ascii=False)

    # ── HTML COMPLET ────────────────────────────────────────────────────────
    html = f'''<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AHS Report — {_he(model)} — {_he(meta['generated'][:10])}</title>
<meta name="description" content="Rapport d'analyse AHS HPE - {model}">
<style>
:root {{
  --bg:#0d1117; --bg2:#161b22; --bg3:#21262d; --bg4:#30363d;
  --border:rgba(48,54,61,0.9); --border2:rgba(99,110,123,0.5);
  --text:#e6edf3; --text2:#8b949e; --text3:#6e7681;
  --accent:#0078BF; --accent2:#1f9ee0;
  --crit:#f85149; --warn:#d29922; --info:#388bfd; --ok:#3fb950;
  --mono:'JetBrains Mono','Consolas','Courier New',monospace;
  --sans:-apple-system,'Segoe UI','Helvetica Neue',Arial,sans-serif;
  --r:8px; --rl:12px;
  --shadow:0 4px 12px rgba(0,0,0,0.3);
  --transition:all 0.2s ease;
}}

[data-theme="light"] {{
  --bg:#ffffff; --bg2:#f6f8fa; --bg3:#eaeef2; --bg4:#d0d7de;
  --border:rgba(0,0,0,0.1); --border2:rgba(0,0,0,0.2);
  --text:#1f2328; --text2:#656d76; --text3:#8c959f;
  --shadow:0 4px 12px rgba(0,0,0,0.1);
}}

*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
html{{scroll-behavior:smooth}}
body{{background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;line-height:1.6;min-height:100vh;transition:var(--transition)}}

/* Scrollbars */
::-webkit-scrollbar{{width:8px;height:8px}}
::-webkit-scrollbar-track{{background:var(--bg)}}
::-webkit-scrollbar-thumb{{background:var(--bg4);border-radius:4px}}
::-webkit-scrollbar-thumb:hover{{background:var(--border2)}}

a{{color:var(--accent2);text-decoration:none;transition:var(--transition)}}
a:hover{{color:var(--accent)}}

button{{cursor:pointer;font-family:inherit}}

/* TOP HEADER */
.top-header{{background:var(--bg2);border-bottom:1px solid var(--border);padding:1rem 2rem;display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;position:sticky;top:0;z-index:100;backdrop-filter:blur(8px)}}
.top-logo{{display:flex;align-items:center;gap:12px}}
.top-logo-box{{width:40px;height:40px;background:linear-gradient(135deg,#0078BF,#005a8e);border-radius:var(--r);display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:var(--shadow)}}
.top-logo-box svg{{width:22px;height:22px;fill:white}}
.top-brand h1{{font-size:16px;font-weight:600;letter-spacing:-0.3px}}
.top-brand p{{font-size:11px;color:var(--text3);font-family:var(--mono);margin-top:2px}}
.top-actions{{display:flex;align-items:center;gap:8px}}
.top-status{{display:flex;align-items:center;gap:8px}}
.status-pill{{display:inline-flex;align-items:center;gap:6px;padding:6px 14px;border-radius:20px;font-size:12px;font-weight:600;font-family:var(--mono);transition:var(--transition)}}
.status-dot{{width:8px;height:8px;border-radius:50%}}
.status-crit{{background:rgba(248,81,73,0.12);color:var(--crit);border:1px solid rgba(248,81,73,0.3)}}
.status-crit .status-dot{{background:var(--crit);animation:pulse 1.5s ease-in-out infinite}}
.status-warn{{background:rgba(210,153,34,0.12);color:var(--warn);border:1px solid rgba(210,153,34,0.3)}}
.status-warn .status-dot{{background:var(--warn)}}
.status-ok{{background:rgba(63,185,80,0.12);color:var(--ok);border:1px solid rgba(63,185,80,0.3)}}
.status-ok .status-dot{{background:var(--ok)}}
@keyframes pulse{{0%,100%{{opacity:1;box-shadow:0 0 0 0 rgba(248,81,73,.4)}}50%{{opacity:.7;box-shadow:0 0 0 5px rgba(248,81,73,0)}}}}
.meta-info{{font-size:11px;color:var(--text3);font-family:var(--mono);text-align:right}}

/* Action buttons */
.btn{{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:var(--r);border:1px solid var(--border);background:var(--bg3);color:var(--text);font-size:12px;transition:var(--transition)}}
.btn:hover{{background:var(--bg4);border-color:var(--border2)}}
.btn svg{{width:14px;height:14px}}
.btn-theme{{background:transparent;border-color:transparent}}
.btn-theme:hover{{background:var(--bg3)}}

/* LAYOUT */
.container{{max-width:1440px;margin:0 auto;padding:2rem}}

/* SECTION */
.section{{margin-bottom:2.5rem;animation:fadeIn 0.4s ease}}
@keyframes fadeIn{{from{{opacity:0;transform:translateY(10px)}}to{{opacity:1;transform:translateY(0)}}}}
.section-head{{display:flex;align-items:center;gap:10px;margin-bottom:1rem;padding-bottom:10px;border-bottom:1px solid var(--border)}}
.section-head h2{{font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:0.8px}}
.section-head svg{{width:18px;height:18px;stroke:var(--accent2);fill:none;stroke-width:1.5;flex-shrink:0}}
.section-count{{margin-left:auto;font-size:11px;color:var(--text3);font-family:var(--mono)}}

/* STATS */
.stats-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:2rem}}
.stat-card{{background:var(--bg2);border:1px solid var(--border);border-radius:var(--rl);padding:1.25rem;position:relative;overflow:hidden;transition:var(--transition)}}
.stat-card:hover{{transform:translateY(-2px);box-shadow:var(--shadow)}}
.stat-card::before{{content:'';position:absolute;top:0;left:0;right:0;height:3px}}
.sc-crit::before{{background:var(--crit)}}.sc-warn::before{{background:var(--warn)}}
.sc-info::before{{background:var(--info)}}.sc-ok::before{{background:var(--ok)}}
.stat-value{{font-size:34px;font-weight:700;font-family:var(--mono);letter-spacing:-1px;margin-bottom:4px;line-height:1}}
.sc-crit .stat-value{{color:var(--crit)}}.sc-warn .stat-value{{color:var(--warn)}}
.sc-info .stat-value{{color:var(--info)}}.sc-ok .stat-value{{color:var(--ok)}}
.stat-label{{font-size:11px;color:var(--text3);text-transform:uppercase;letter-spacing:0.8px}}

/* SYSINFO */
.sysinfo-grid{{display:grid;grid-template-columns:repeat(2,1fr);gap:1px;background:var(--border);border:1px solid var(--border);border-radius:var(--rl);overflow:hidden}}
.si-row{{background:var(--bg2);padding:10px 14px;display:flex;justify-content:space-between;align-items:center;gap:8px;transition:background 0.1s}}
.si-row:hover{{background:var(--bg3)}}
.si-key{{font-size:12px;color:var(--text3);flex-shrink:0}}
.si-val{{font-size:12px;font-weight:500;color:var(--text);font-family:var(--mono);text-align:right;word-break:break-all;max-width:60%}}

/* HEALTH */
.health-grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}}
.health-item{{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);padding:14px;transition:var(--transition)}}
.health-item:hover{{border-color:var(--border2)}}
.health-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}}
.health-label{{font-size:12px;color:var(--text2);font-weight:500}}
.health-score{{font-size:14px;font-weight:700;font-family:var(--mono)}}
.health-bar{{height:6px;background:var(--bg4);border-radius:3px;overflow:hidden;margin-bottom:6px}}
.health-fill{{height:100%;border-radius:3px;transition:width 1.2s cubic-bezier(.4,0,.2,1)}}
.health-detail{{font-size:11px;color:var(--text3)}}

/* TIMELINE CHART */
.timeline-container{{background:var(--bg2);border:1px solid var(--border);border-radius:var(--rl);padding:1.5rem;margin-bottom:2rem}}
.chart-placeholder{{height:200px;display:flex;align-items:flex-end;gap:4px;overflow-x:auto;padding-bottom:10px}}
.chart-bar{{flex:1;min-width:20px;display:flex;flex-direction:column;align-items:center;gap:4px;position:relative}}
.chart-bar-h{{width:100%;border-radius:3px 3px 0 0;transition:height 0.3s ease}}
.chart-bar-h.crit{{background:var(--crit)}}.chart-bar-h.warn{{background:var(--warn)}}
.chart-bar-h.info{{background:var(--info)}}.chart-bar-h.ok{{background:var(--ok)}}
.chart-label{{font-size:9px;color:var(--text3);font-family:var(--mono);transform:rotate(-45deg);transform-origin:left}}

/* TOP ERRORS */
.top-errors{{background:var(--bg2);border:1px solid var(--border);border-radius:var(--rl);padding:1.25rem;margin-bottom:2rem}}
.error-item{{display:flex;align-items:flex-start;gap:10px;padding:10px 0;border-bottom:1px solid var(--border)}}
.error-item:last-child{{border-bottom:none}}
.error-count{{font-size:18px;font-weight:700;font-family:var(--mono);color:var(--crit);min-width:40px}}
.error-content{{flex:1}}
.error-msg{{font-size:13px;color:var(--text);margin-bottom:4px}}
.error-meta{{font-size:11px;color:var(--text3)}}

/* EVENTS FILTER */
.filter-toolbar{{display:flex;gap:8px;margin-bottom:1rem;flex-wrap:wrap;align-items:center;background:var(--bg2);padding:10px;border-radius:var(--rl);border:1px solid var(--border)}}
.filter-btn{{display:inline-flex;align-items:center;gap:5px;padding:6px 14px;border-radius:20px;border:1px solid var(--border);background:transparent;color:var(--text2);font-size:12px;transition:var(--transition)}}
.filter-btn:hover{{border-color:var(--border2);color:var(--text);background:var(--bg3)}}
.filter-btn.active{{background:var(--bg3);color:var(--text);border-color:var(--border2)}}
.filter-btn.f-crit{{background:rgba(248,81,73,.12);color:var(--crit);border-color:rgba(248,81,73,.3)}}
.filter-btn.f-warn{{background:rgba(210,153,34,.12);color:var(--warn);border-color:rgba(210,153,34,.3)}}
.filter-btn.f-ok{{background:rgba(63,185,80,.12);color:var(--ok);border-color:rgba(63,185,80,.3)}}
.search-box{{flex:1;min-width:200px;max-width:400px;background:var(--bg);border:1px solid var(--border);border-radius:var(--r);padding:8px 12px;font-size:13px;color:var(--text);outline:none;font-family:var(--sans);transition:var(--transition)}}
.search-box:focus{{border-color:var(--accent);box-shadow:0 0 0 2px rgba(0,120,191,0.2)}}
.export-btns{{display:flex;gap:6px}}

/* EVENTS LIST */
.ev-list{{display:flex;flex-direction:column;gap:8px}}
.ev{{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);padding:12px 14px;cursor:pointer;transition:var(--transition);border-left:4px solid transparent;outline:none}}
.ev:hover{{border-color:var(--border2);transform:translateX(2px)}}
.ev:focus{{box-shadow:0 0 0 2px var(--accent);border-color:var(--accent)}}
.ev.ev-critical{{border-left-color:var(--crit)}}.ev.ev-warning{{border-left-color:var(--warn)}}
.ev.ev-ok{{border-left-color:var(--ok)}}.ev.ev-info{{border-left-color:var(--info)}}
.ev-head{{display:flex;align-items:center;gap:10px}}
.ev-icon{{width:24px;height:24px;border-radius:5px;display:flex;align-items:center;justify-content:center;flex-shrink:0}}
.ev-icon svg{{width:14px;height:14px;fill:none;stroke-width:2}}
.ic-critical{{background:rgba(248,81,73,.12)}} .ic-critical svg{{stroke:var(--crit)}}
.ic-warning{{background:rgba(210,153,34,.12)}}  .ic-warning svg{{stroke:var(--warn)}}
.ic-ok{{background:rgba(63,185,80,.12)}}        .ic-ok svg{{stroke:var(--ok)}}
.ic-info{{background:rgba(56,139,253,.12)}}      .ic-info svg{{stroke:var(--info)}}
.ev-title{{font-size:13px;font-weight:500;color:var(--text);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.ev.expanded .ev-title{{white-space:normal}}
.ev-time{{font-size:11px;color:var(--text3);font-family:var(--mono);white-space:nowrap;flex-shrink:0}}
.ev-meta{{display:flex;gap:12px;margin-top:8px;padding-left:34px;flex-wrap:wrap}}
.ev-meta span{{font-size:11px;color:var(--text3)}}
.ev-cat{{padding:2px 8px;border-radius:5px;font-size:10px;font-weight:600;text-transform:uppercase}}
.cat-storage{{background:rgba(56,139,253,.12);color:var(--info)}}
.cat-memory{{background:rgba(210,153,34,.12);color:var(--warn)}}
.cat-power{{background:rgba(63,185,80,.12);color:var(--ok)}}
.cat-thermal{{background:rgba(248,81,73,.1);color:#ff7b72}}
.cat-network{{background:rgba(118,75,162,.12);color:#d2a8ff}}
.cat-firmware{{background:rgba(56,139,253,.08);color:var(--info)}}
.cat-system{{background:rgba(99,110,123,.15);color:var(--text2)}}
.cat-security{{background:rgba(248,81,73,.08);color:#ff7b72}}
.ev-detail{{display:none;margin-top:10px;padding:12px;background:var(--bg);border:1px solid var(--border);border-radius:var(--r);font-size:12px;color:var(--text2);font-family:var(--mono);line-height:1.7;white-space:pre-wrap;word-break:break-word;max-height:300px;overflow-y:auto}}
.ev.expanded .ev-detail{{display:block;animation:slideDown 0.2s ease}}
@keyframes slideDown{{from{{opacity:0;transform:translateY(-5px)}}to{{opacity:1;transform:translateY(0)}}}}

/* TABS */
.tab-row{{display:flex;gap:4px;margin-bottom:1rem;border-bottom:1px solid var(--border);padding-bottom:0;flex-wrap:wrap;overflow-x:auto}}
.tab-btn{{padding:8px 16px;background:transparent;border:none;border-bottom:2px solid transparent;color:var(--text2);font-size:12px;cursor:pointer;transition:var(--transition);margin-bottom:-1px;font-family:var(--sans);display:flex;align-items:center;gap:6px;white-space:nowrap}}
.tab-btn:hover{{color:var(--text);background:var(--bg3);border-radius:var(--r) var(--r) 0 0}}
.tab-btn.active{{color:var(--accent2);border-bottom-color:var(--accent);background:var(--bg3)}}
.tab-badge{{font-size:10px;padding:2px 6px;border-radius:8px;font-weight:600}}
.badge-crit{{background:rgba(248,81,73,.15);color:var(--crit)}}
.badge-warn{{background:rgba(210,153,34,.15);color:var(--warn)}}
.badge-info{{background:rgba(56,139,253,.12);color:var(--info)}}
.cat-panel{{display:none;animation:fadeIn 0.3s ease}}.cat-panel.active{{display:block}}

/* RAW FILES TABLE */
.table-container{{overflow-x:auto;background:var(--bg2);border:1px solid var(--border);border-radius:var(--rl)}}
.raw-table{{width:100%;border-collapse:collapse;font-size:12px;min-width:800px}}
.raw-table th{{text-align:left;padding:12px 14px;color:var(--text3);font-weight:600;border-bottom:2px solid var(--border);font-size:11px;text-transform:uppercase;letter-spacing:.5px;background:var(--bg3)}}
.raw-table td{{padding:10px 14px;border-bottom:1px solid var(--border);vertical-align:top}}
.raw-table tr:last-child td{{border-bottom:none}}
.raw-table tr:hover td{{background:var(--bg3)}}
.raw-table code{{color:var(--text);font-family:var(--mono);background:var(--bg4);padding:2px 6px;border-radius:4px}}
.badge{{padding:3px 8px;border-radius:5px;font-size:10px;font-weight:600;display:inline-block}}
.badge-gzip{{background:rgba(63,185,80,.12);color:var(--ok)}}
.badge-stored{{background:rgba(56,139,253,.1);color:var(--info)}}
.parsed-col{{color:var(--text2);max-width:300px}}

/* FOOTER */
.report-footer{{text-align:center;padding:2rem;color:var(--text3);font-size:11px;font-family:var(--mono);border-top:1px solid var(--border);margin-top:3rem}}

.empty{{text-align:center;padding:3rem;color:var(--text3);font-size:13px;border:2px dashed var(--border);border-radius:var(--rl);background:var(--bg2)}}

/* Highlight search */
.mark{{background:rgba(210,153,34,.3);color:inherit;padding:0 2px;border-radius:2px}}

/* Responsive */
@media print{{
  body{{background:white;color:#1a1a1a}}
  .top-header{{background:#f5f5f5;border-color:#ddd;position:static}}
  .stat-card,.si-row,.health-item,.ev{{background:white;border-color:#ddd}}
  .filter-toolbar,.btn,.export-btns{{display:none}}
  .ev-detail{{display:block!important}}
}}
@media(max-width:1100px){{
  .stats-grid{{grid-template-columns:repeat(2,1fr)}}
  .health-grid{{grid-template-columns:repeat(2,1fr)}}
}}
@media(max-width:768px){{
  .stats-grid{{grid-template-columns:1fr 1fr}}
  .health-grid{{grid-template-columns:1fr}}
  .sysinfo-grid{{grid-template-columns:1fr}}
  .container{{padding:1rem}}
  .top-header{{flex-direction:column;align-items:flex-start}}
  .top-actions{{flex-wrap:wrap}}
}}
@media(max-width:480px){{
  .stats-grid{{grid-template-columns:1fr 1fr}}
  .filter-toolbar{{flex-direction:column}}
  .search-box{{max-width:100%}}
}}

/* Accessibility */
.sr-only{{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0}}
:focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}
</style>
</head>
<body data-theme="dark">

<!-- TOP HEADER -->
<header class="top-header" role="banner">
  <div class="top-logo">
    <div class="top-logo-box" aria-hidden="true">
      <svg viewBox="0 0 24 24"><path d="M2 3h20v18H2V3zm2 2v14h16V5H4zm2 3h12v1H6V8zm0 3h12v1H6v-1zm0 3h8v1H6v-1z"/></svg>
    </div>
    <div class="top-brand">
      <h1>{t['title']} — {_he(model)}</h1>
      <p>{t['subtitle']} · S/N: {_he(serial)}</p>
    </div>
  </div>
  <div class="top-actions">
    <div class="top-status">
      <div class="status-pill {global_class}" role="status" aria-live="polite">
        <span class="status-dot" aria-hidden="true"></span>{global_status}
      </div>
    </div>
    <button class="btn btn-theme" onclick="toggleTheme()" aria-label="{t['theme_dark']}" title="{t['theme_dark']}">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><path d="M12 1v2m0 18v2M4.22 4.22l1.42 1.42m12.72 12.72l1.42 1.42M1 12h2m18 0h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
    </button>
    <div class="export-btns">
      <button class="btn" onclick="exportCSV()" aria-label="{t['export_csv']}" title="{t['export_csv']}">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>
        <span class="sr-only">{t['export_csv']}</span>
      </button>
      <button class="btn" onclick="exportJSON()" aria-label="{t['export_json']}" title="{t['export_json']}">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>
        <span class="sr-only">{t['export_json']}</span>
      </button>
    </div>
    <div class="meta-info">
      {t['generated_on']}: {_he(meta['generated'][:10])}<br>
      {_he(meta['ahs_file'])}
    </div>
  </div>
</header>

<main class="container" role="main">

<!-- STATISTIQUES -->
<section class="stats-grid" aria-label="{t['stats_critical']}">
  <div class="stat-card sc-crit">
    <div class="stat-value">{n_crit}</div>
    <div class="stat-label">{t['stats_critical']}</div>
  </div>
  <div class="stat-card sc-warn">
    <div class="stat-value">{n_warn}</div>
    <div class="stat-label">{t['stats_warning']}</div>
  </div>
  <div class="stat-card sc-info">
    <div class="stat-value">{n_info}</div>
    <div class="stat-label">{t['stats_info']}</div>
  </div>
  <div class="stat-card sc-ok">
    <div class="stat-value">{n_ok}</div>
    <div class="stat-label">{t['stats_ok']}</div>
  </div>
</section>

<!-- INFORMATIONS SYSTÈME -->
<section class="section" aria-labelledby="sysinfo-title">
  <div class="section-head">
    <svg viewBox="0 0 24 24"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>
    <h2 id="sysinfo-title">{t['section_system']}</h2>
    <span class="section-count">{len(server)} champs</span>
  </div>
  <div class="sysinfo-grid" role="list">
    {sysinfo_html(server)}
  </div>
</section>

<!-- SANTÉ COMPOSANTS -->
<section class="section" aria-labelledby="health-title">
  <div class="section-head">
    <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
    <h2 id="health-title">{t['section_health']}</h2>
  </div>
  <div class="health-grid">
    {health_html(health)}
  </div>
</section>

<!-- CHRONOLOGIE -->
<section class="section" aria-labelledby="timeline-title">
  <div class="section-head">
    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
    <h2 id="timeline-title">{t['section_timeline']}</h2>
  </div>
  <div class="timeline-container">
    <div class="chart-placeholder" id="timelineChart" aria-label="{t['events_per_day']}">
      <!-- Généré par JS -->
    </div>
  </div>
</section>

<!-- TOP ERREURS -->
{f'''
<section class="section" aria-labelledby="errors-title">
  <div class="section-head">
    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
    <h2 id="errors-title">{t['top_errors']}</h2>
  </div>
  <div class="top-errors">
    {''.join(f'<div class="error-item"><span class="error-count">{e["count"]}x</span><div class="error-content"><div class="error-msg">{_he(e["message"])}</div><div class="error-meta">{e["severity"]} · {e["category"]}</div></div></div>' for e in top_errors[:10]) if top_errors else f'<div class="empty">{t["no_events"]}</div>'}
  </div>
</section>
''' if top_errors else ''}

<!-- JOURNAL ÉVÉNEMENTS -->
<section class="section" aria-labelledby="events-title">
  <div class="section-head">
    <svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
    <h2 id="events-title">{t['section_events']}</h2>
    <span class="section-count" id="evCount">{len(events)} {t['total_events']}</span>
  </div>
  
  <div class="filter-toolbar" role="toolbar" aria-label="Filtres">
    <button class="filter-btn active f-all" onclick="filterEvts('ALL', this)" role="radio" aria-checked="true">{t['filter_all']}</button>
    <button class="filter-btn f-crit" onclick="filterEvts('CRITICAL', this)" role="radio" aria-checked="false">{t['filter_critical']}</button>
    <button class="filter-btn f-warn" onclick="filterEvts('WARNING', this)" role="radio" aria-checked="false">{t['filter_warning']}</button>
    <button class="filter-btn f-ok" onclick="filterEvts('OK', this)" role="radio" aria-checked="false">{t['filter_ok']}</button>
    <input type="text" class="search-box" placeholder="{t['search_placeholder']}" oninput="searchEvts(this.value)" aria-label="{t['search_placeholder']}">
  </div>
  
  <div class="tab-row" id="catTabs" role="tablist">
    {cat_tabs_html}
  </div>
  <div id="catPanels">
    {cat_panels_html}
  </div>
</section>

<!-- FICHIERS EXTRAITS -->
<section class="section" aria-labelledby="files-title">
  <div class="section-head">
    <svg viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h7"/></svg>
    <h2 id="files-title">{t['section_files']}</h2>
    <span class="section-count">{len(raw_files)} fichiers</span>
  </div>
  <div class="table-container">
    <table class="raw-table">
      <thead><tr>
        <th scope="col">Nom</th><th scope="col">Type</th>
        <th scope="col">Taille archive</th><th scope="col">Décompressé</th>
        <th scope="col">Période</th><th scope="col">Contenu</th>
      </tr></thead>
      <tbody>
        {raw_table_html(raw_files)}
      </tbody>
    </table>
  </div>
</section>

</main>

<!-- FOOTER -->
<footer class="report-footer">
  {t['title']} · HPE ProLiant · Format ABJR · {_he(meta['generated'])} · {_he(meta['ahs_file'])} ({_fmt_bytes(meta['file_size'])})
</footer>

<script>
// ── Données événements ────────────────────────────────────────────────
const ALL_EVENTS = {events_json};
const TIMELINE_DATA = {timeline_json};
const TOP_ERRORS = {top_errors_json};
const LANG = '{lang}';

// ── Theme toggle ──────────────────────────────────────────────────────
function toggleTheme() {{
  const body = document.body;
  const current = body.getAttribute('data-theme');
  const next = current === 'dark' ? 'light' : 'dark';
  body.setAttribute('data-theme', next);
  localStorage.setItem('ahs-theme', next);
}}

// Restore theme
(function() {{
  const saved = localStorage.getItem('ahs-theme') || 'dark';
  document.body.setAttribute('data-theme', saved);
}})();

// ── Event expansion ───────────────────────────────────────────────────
function toggleEv(el) {{
  el.classList.toggle('expanded');
  const expanded = el.classList.contains('expanded');
  el.setAttribute('aria-expanded', expanded);
}}

// Attach click handlers
document.querySelectorAll('.ev').forEach(ev => {{
  ev.addEventListener('click', function() {{ toggleEv(this); }});
  ev.addEventListener('keydown', function(e) {{
    if (e.key === 'Enter' || e.key === ' ') {{
      e.preventDefault();
      toggleEv(this);
    }}
  }});
}});

// ── Filtering ─────────────────────────────────────────────────────────
let currentFilter = 'ALL';
let currentSearch = '';
let currentCat = null;

function filterEvts(sev, btn) {{
  currentFilter = sev;
  document.querySelectorAll('.filter-btn').forEach(b => {{
    b.classList.remove('active','f-crit','f-warn','f-ok');
    b.setAttribute('aria-checked', 'false');
  }});
  btn.classList.add('active');
  btn.setAttribute('aria-checked', 'true');
  if (sev === 'CRITICAL') btn.classList.add('f-crit');
  if (sev === 'WARNING')  btn.classList.add('f-warn');
  if (sev === 'OK')       btn.classList.add('f-ok');
  applyFilters();
}}

function searchEvts(val) {{
  currentSearch = val.toLowerCase();
  applyFilters();
}}

function showCat(cat) {{
  currentCat = cat;
  document.querySelectorAll('.cat-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => {{
    b.classList.remove('active');
    b.setAttribute('aria-selected', 'false');
  }});
  document.getElementById('cat-' + cat).classList.add('active');
  document.getElementById('tab-' + cat).classList.add('active');
  document.getElementById('tab-' + cat).setAttribute('aria-selected', 'true');
  applyFilters();
}}

function applyFilters() {{
  let count = 0;
  const activePanel = document.querySelector('.cat-panel.active');
  const evs = activePanel ? activePanel.querySelectorAll('.ev') : document.querySelectorAll('.ev');
  
  evs.forEach(ev => {{
    const sev = ev.dataset.sev || '';
    const cat = ev.dataset.cat || '';
    const title = ev.querySelector('.ev-title')?.textContent.toLowerCase() || '';
    const detail = ev.querySelector('.ev-detail')?.textContent.toLowerCase() || '';
    
    const matchSev = currentFilter === 'ALL' || sev === currentFilter;
    const matchCat = !currentCat || cat === currentCat;
    const matchSearch = !currentSearch || title.includes(currentSearch) || detail.includes(currentSearch);
    
    const show = matchSev && matchCat && matchSearch;
    ev.style.display = show ? '' : 'none';
    if (show) count++;
  }});
  
  document.getElementById('evCount').textContent = count + ' {t["total_events"]}';
}}

// Init first tab
(function() {{
  const firstTab = document.querySelector('.tab-btn');
  if (firstTab) {{
    const cat = firstTab.id.replace('tab-','');
    showCat(cat);
  }}
}})();

// ── Timeline chart ────────────────────────────────────────────────────
function renderTimeline() {{
  const container = document.getElementById('timelineChart');
  if (!TIMELINE_DATA.labels || TIMELINE_DATA.labels.length === 0) {{
    container.innerHTML = '<div class="empty">Aucune donnée temporelle</div>';
    return;
  }}
  
  const maxVal = Math.max(
    ...TIMELINE_DATA.critical, ...TIMELINE_DATA.warning,
    ...TIMELINE_DATA.info, ...TIMELINE_DATA.ok, 1
  );
  
  let html = '';
  TIMELINE_DATA.labels.forEach((day, i) => {{
    const crit = TIMELINE_DATA.critical[i] || 0;
    const warn = TIMELINE_DATA.warning[i] || 0;
    const info = TIMELINE_DATA.info[i] || 0;
    const ok = TIMELINE_DATA.ok[i] || 0;
    const total = crit + warn + info + ok;
    
    // Stack bars
    const segments = [];
    if (crit) segments.push({{h: crit/maxVal*100, c: 'crit'}});
    if (warn) segments.push({{h: warn/maxVal*100, c: 'warn'}});
    if (info) segments.push({{h: info/maxVal*100, c: 'info'}});
    if (ok) segments.push({{h: ok/maxVal*100, c: 'ok'}});
    
    html += `<div class="chart-bar" title="${{day}}: ${{total}} événements">`;
    segments.forEach(s => {{
      html += `<div class="chart-bar-h ${{s.c}}" style="height:${{s.h}}%"></div>`;
    }});
    html += `<span class="chart-label">${{day.slice(5)}}</span>`;
    html += `</div>`;
  }});
  
  container.innerHTML = html;
}}

renderTimeline();

// ── Export CSV ────────────────────────────────────────────────────────
function exportCSV() {{
  const headers = ['Severity', 'Timestamp', 'Category', 'Source', 'Message'];
  const rows = ALL_EVENTS.map(e => [
    e.sev, e.time || '', e.category, e.source, '"' + e.detail.replace(/"/g, '""') + '"'
  ]);
  
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\\n');
  downloadFile(csv, 'ahs_events.csv', 'text/csv');
}}

// ── Export JSON ───────────────────────────────────────────────────────
function exportJSON() {{
  const data = {{
    generated: '{_he(meta["generated"])}',
    server: {json.dumps(server, ensure_ascii=False)},
    events: ALL_EVENTS,
    health: {json.dumps([{**h, 'label': t.get(h['label'], h['label'])} for h in health], ensure_ascii=False)},
    timeline: TIMELINE_DATA,
    top_errors: TOP_ERRORS
  }};
  
  downloadFile(JSON.stringify(data, null, 2), 'ahs_report.json', 'application/json');
}}

function downloadFile(content, filename, type) {{
  const blob = new Blob([content], {{type}});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}}

// ── Keyboard shortcuts ────────────────────────────────────────────────
document.addEventListener('keydown', (e) => {{
  if (e.key === '/' && document.activeElement.tagName !== 'INPUT') {{
    e.preventDefault();
    document.querySelector('.search-box')?.focus();
  }}
  if (e.key === 'Escape') {{
    document.querySelectorAll('.ev.expanded').forEach(ev => ev.classList.remove('expanded'));
  }}
}});

console.log('AHS Report loaded:', ALL_EVENTS.length, 'events');
</script>

</body>
</html>'''

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"✓ Rapport HTML généré: {output_path} ({os.path.getsize(output_path)//1024} KB)")


# ─────────────────────────────────────────────────────────────────────────────
#  UTILITAIRES
# ─────────────────────────────────────────────────────────────────────────────

def _he(s: str) -> str:
    """Échapper HTML."""
    return (str(s)
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;'))

def _fmt_bytes(n: int) -> str:
    if n == 0: return '—'
    if n >= 1_048_576: return f"{n/1_048_576:.1f} MB"
    if n >= 1_024:     return f"{n/1_024:.1f} KB"
    return f"{n} B"


# ─────────────────────────────────────────────────────────────────────────────
#  POINT D'ENTRÉE
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='HPE AHS Log Analyzer v2 — Parse un fichier .ahs et génère un rapport HTML interactif.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Exemples:
  python3 ahs_analyzer_v2.py serveur.ahs
  python3 ahs_analyzer_v2.py serveur.ahs --output /tmp/rapport.html
  python3 ahs_analyzer_v2.py serveur.ahs --lang en
  python3 ahs_analyzer_v2.py serveur.ahs -o rapport.html --quiet

Fonctionnalités:
  - Interface moderne avec thème clair/sombre
  - Timeline interactive des événements
  - Export CSV/JSON des logs
  - Recherche full-text avec highlights
  - Statistiques enrichies (top erreurs)
  - Support multi-langues (fr/en)
  - Accessibilité améliorée (ARIA, navigation clavier)
  - Raccourcis: / pour rechercher, ESC pour fermer
'''
    )
    parser.add_argument('ahs_file', help='Fichier .ahs HPE ProLiant')
    parser.add_argument('--output', '-o', default=None,
                        help='Fichier HTML de sortie (défaut: <nom_fichier>_report.html)')
    parser.add_argument('--lang', '-l', default='fr', choices=['fr', 'en'],
                        help='Langue du rapport (défaut: fr)')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Mode silencieux (pas de logs de progression)')
    args = parser.parse_args()

    ahs_path = args.ahs_file
    if not os.path.exists(ahs_path):
        print(f"ERREUR: Fichier introuvable: {ahs_path}", file=sys.stderr)
        sys.exit(1)

    if args.output:
        html_path = args.output
    else:
        stem = Path(ahs_path).stem
        html_path = str(Path(ahs_path).parent / f"{stem}_report_v2.html")

    cb = (lambda msg: None) if args.quiet else None

    print(f"{'='*60}")
    print(f"  HPE AHS Log Analyzer v2 — Format ABJR")
    print(f"{'='*60}")
    print(f"Fichier : {ahs_path}")
    print(f"Sortie  : {html_path}")
    print(f"Langue  : {args.lang.upper()}")
    print()

    try:
        result = parse_ahs(ahs_path, progress_cb=cb)
    except ValueError as e:
        print(f"\nERREUR: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\nERREUR inattendue: {e}", file=sys.stderr)
        import traceback; traceback.print_exc()
        sys.exit(1)

    print()
    print("─" * 60)
    print(f"Modèle       : {result['server'].get('Modèle', 'N/A')}")
    print(f"Série        : {result['server'].get('Numéro de série', 'N/A')}")
    print(f"iLO          : {result['server'].get('iLO (firmware actuel)', result['server'].get('iLO (modèle)', 'N/A'))}")
    print(f"Évènements   : {len(result['events'])} uniques")
    print(f"  Critiques  : {sum(1 for e in result['events'] if e['sev']=='CRITICAL')}")
    print(f"  Warnings   : {sum(1 for e in result['events'] if e['sev']=='WARNING')}")
    print(f"  OK/Info    : {sum(1 for e in result['events'] if e['sev'] in ('OK','INFO'))}")
    print(f"Erreurs top  : {len(result['top_errors'])} patterns identifiés")
    print("─" * 60)
    print()

    generate_html(result, html_path, lang=args.lang)


if __name__ == '__main__':
    main()
