"""Creates real.db with synthetic rows for the fictional 'real' vendor portal.

Run: python -m backend.real_app.seed
"""
import hashlib
import hmac
import os
import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
REAL_DB = ROOT_DIR / "real.db"

ITERATIONS = 200_000


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), ITERATIONS)
    return hmac.compare_digest(digest.hex(), digest_hex)


RECORDS = [
    ("BA-BLT-0101", "Hex bolt M8x40, stainless steel A4", "Shakti Fasteners Pvt Ltd", 4200),
    ("BA-BLT-0102", "Hex bolt M10x60, titanium grade 5", "Shakti Fasteners Pvt Ltd", 860),
    ("BA-BLT-0115", "Shear bolt 1/4-28 UNF, aerospace grade", "Nilgiri Precision Works", 1500),
    ("BA-NUT-0201", "Self-locking nut M8, cadmium plated", "Shakti Fasteners Pvt Ltd", 5100),
    ("BA-WSH-0230", "Flat washer M10, stainless steel", "Deccan Hardware Supplies", 9000),
    ("BA-BRG-0301", "Deep groove ball bearing 6204-2RS", "Kaveri Bearings Ltd", 640),
    ("BA-BRG-0302", "Spherical plain bearing GE20ES", "Kaveri Bearings Ltd", 310),
    ("BA-BRG-0318", "Needle roller bearing HK1012", "Narmada Motion Components", 1200),
    ("BA-SNS-0401", "Pressure sensor 0-250 bar, 4-20mA", "Vayu Instruments Pvt Ltd", 85),
    ("BA-SNS-0402", "Thermocouple type K, 300mm probe", "Vayu Instruments Pvt Ltd", 240),
    ("BA-SNS-0410", "MEMS accelerometer module, 3-axis", "Aravali Electronics", 120),
    ("BA-SNS-0415", "Hall effect proximity sensor", "Aravali Electronics", 300),
    ("BA-CNN-0501", "Circular connector, 19-pin, MIL-style", "Ganga Interconnect Systems", 410),
    ("BA-CNN-0502", "Crimp contact, size 20, gold plated", "Ganga Interconnect Systems", 12000),
    ("BA-HYD-0601", "Hydraulic hose assembly 1/2in, 600mm", "Sahyadri Fluid Power", 95),
    ("BA-HYD-0605", "O-ring kit, Viton, assorted", "Sahyadri Fluid Power", 220),
    ("BA-ALU-0701", "Aluminium sheet 7075-T6, 2mm", "Konkan Alloys Pvt Ltd", 60),
    ("BA-ALU-0702", "Aluminium extrusion 6061, angle 25x25", "Konkan Alloys Pvt Ltd", 140),
    ("BA-CMP-0801", "Carbon fibre prepreg roll, 300mm", "Thar Composites", 18),
    ("BA-CMP-0805", "Honeycomb core panel, Nomex 10mm", "Thar Composites", 44),
    ("BA-ELC-0901", "Wire harness, 12-way, PTFE insulated", "Aravali Electronics", 75),
    ("BA-ELC-0910", "DC-DC converter 28V to 5V, 15W", "Vindhya Power Devices", 130),
    ("BA-SEL-1001", "Gasket, silicone, flange type B", "Deccan Hardware Supplies", 700),
    ("BA-SPR-1101", "Compression spring, Inconel, 12mm", "Nilgiri Precision Works", 980),
    ("BA-RVT-1201", "Blind rivet 4.8mm, monel", "Shakti Fasteners Pvt Ltd", 15000),
]

DOCUMENTS = [
    ("Public Product Catalogue 2026", "Public_Catalogue.pdf",
     "Bharat Aerotech Systems Pvt Ltd public catalogue of standard parts for registered vendors. "
     "Includes fasteners, bearings, sensors, connectors and composite materials. Prices on request."),
    ("Delivery Schedule Q1", "Delivery_Schedule_Q1.pdf",
     "Planned delivery windows for Q1: fasteners weeks 2 and 6, bearings week 4, sensors week 8. "
     "Vendors must confirm dispatch 72 hours before arrival at the Hosur receiving dock."),
    ("Vendor Onboarding Guide", "Vendor_Onboarding_Guide.pdf",
     "Steps to become an approved vendor: registration, quality audit, sample approval, and "
     "contract signing. Contact the vendor desk through this portal."),
    ("Quality Inspection Checklist", "Quality_Inspection_Checklist.pdf",
     "Incoming inspection checklist: certificate of conformance, dimensional checks, surface "
     "finish, packaging and labelling. Non-conforming lots are returned within 5 working days."),
]


def seed(path: Path = REAL_DB) -> None:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE records(id INTEGER PRIMARY KEY, part_no TEXT, description TEXT, supplier TEXT, quantity INTEGER);
        CREATE TABLE documents(id INTEGER PRIMARY KEY, title TEXT, filename TEXT, content_text TEXT);
        """
    )
    conn.execute("INSERT INTO users VALUES (?,?,?)", ("vendor_demo", hash_password("Vend0r#2026"), "vendor"))
    conn.executemany("INSERT INTO records(part_no, description, supplier, quantity) VALUES (?,?,?,?)", RECORDS)
    conn.executemany("INSERT INTO documents(title, filename, content_text) VALUES (?,?,?)", DOCUMENTS)
    conn.commit()
    conn.close()


if __name__ == "__main__":
    seed()
    print(f"Seeded {REAL_DB}: 1 user, {len(RECORDS)} records, {len(DOCUMENTS)} documents")
