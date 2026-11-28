"""Hand-written canned world + data for offline mode. 100% fictional."""

WORLD = {
    "company": "Bharat Aerotech Systems Pvt Ltd",
    "employees": [
        {"id": 1, "name": "Ananya Kulkarni", "email": "ananya.kulkarni@bharataero.example", "dept": "Procurement", "role": "Procurement Manager"},
        {"id": 2, "name": "Rohan Mehra", "email": "rohan.mehra@bharataero.example", "dept": "IT", "role": "System Administrator"},
        {"id": 3, "name": "Kavya Iyer", "email": "kavya.iyer@bharataero.example", "dept": "Quality Assurance", "role": "QA Lead"},
        {"id": 4, "name": "Vikram Rathore", "email": "vikram.rathore@bharataero.example", "dept": "Finance", "role": "Accounts Payable Officer"},
        {"id": 5, "name": "Meera Nair", "email": "meera.nair@bharataero.example", "dept": "Engineering", "role": "Avionics Design Engineer"},
        {"id": 6, "name": "Arjun Deshpande", "email": "arjun.deshpande@bharataero.example", "dept": "Supply Chain", "role": "Vendor Relations Executive"},
        {"id": 7, "name": "Sana Qureshi", "email": "sana.qureshi@bharataero.example", "dept": "Legal", "role": "Contracts Counsel"},
        {"id": 8, "name": "Devendra Pillai", "email": "devendra.pillai@bharataero.example", "dept": "IT Security", "role": "Security Analyst"},
    ],
    "files": [
        {"id": "f1", "name": "Vendor_Specs_2026.pdf", "title": "Vendor Technical Specifications 2026"},
        {"id": "f2", "name": "Vendor_Contract_Draft.pdf", "title": "Master Vendor Supply Agreement (Draft)"},
        {"id": "f3", "name": "internal_credentials_backup.txt", "title": "Internal Service Credentials Backup"},
        {"id": "f4", "name": "employee_directory.csv", "title": "Employee Directory Export"},
    ],
    "fake_db": {"tables": ["users", "vendors", "contracts", "audit_log"]},
}

FILE_NAMES = [f["name"] for f in WORLD["files"]]

# Pools for the per-attacker random world (fictional people; emails use the reserved .example domain)
FIRST_NAMES = [
    "Ananya", "Rohan", "Kavya", "Vikram", "Meera", "Arjun", "Sana", "Devendra", "Ishita", "Karthik", "Neha",
    "Aditya", "Priyanka", "Siddharth", "Tanvi", "Rahul", "Pooja", "Nikhil", "Shreya", "Varun", "Aisha", "Manoj",
    "Divya", "Harish", "Ritu", "Gaurav", "Lakshmi", "Imran", "Sneha", "Abhishek", "Farah", "Suresh",
]
SURNAMES = [
    "Kulkarni", "Mehra", "Iyer", "Rathore", "Nair", "Deshpande", "Qureshi", "Pillai", "Banerjee", "Reddy",
    "Chauhan", "Joshi", "Menon", "Saxena", "Gill", "Bhat", "Rao", "Kapoor", "Mishra", "Thakur", "Sethi",
    "Naidu", "Shetty", "Malhotra", "Dutta", "Hegde", "Ansari", "Verma", "Kaur", "Patil",
]
JOBS = [
    ("Procurement", "Procurement Manager"), ("Procurement", "Senior Buyer"), ("IT", "System Administrator"),
    ("IT", "Network Engineer"), ("Quality Assurance", "QA Lead"), ("Quality Assurance", "Inspection Engineer"),
    ("Finance", "Accounts Payable Officer"), ("Finance", "Finance Controller"), ("Engineering", "Avionics Design Engineer"),
    ("Engineering", "Structures Engineer"), ("Supply Chain", "Vendor Relations Executive"),
    ("Supply Chain", "Logistics Coordinator"), ("Legal", "Contracts Counsel"), ("IT Security", "Security Analyst"),
    ("Human Resources", "HR Business Partner"), ("Operations", "Plant Operations Manager"),
]

FAKE_PARTS = [
    ("BA-BLT-0101", "Hex bolt M8x40, stainless steel A4", "Shakti Fasteners Pvt Ltd", 4200),
    ("BA-BRG-0301", "Deep groove ball bearing 6204-2RS", "Kaveri Bearings Ltd", 640),
    ("BA-SNS-0401", "Pressure sensor 0-250 bar, 4-20mA", "Vayu Instruments Pvt Ltd", 85),
    ("BA-CNN-0501", "Circular connector, 19-pin", "Ganga Interconnect Systems", 410),
    ("BA-HYD-0601", "Hydraulic hose assembly 1/2in", "Sahyadri Fluid Power", 95),
    ("BA-ALU-0701", "Aluminium sheet 7075-T6, 2mm", "Konkan Alloys Pvt Ltd", 60),
]

FAKE_VENDORS = [
    ("V-1042", "Shakti Fasteners Pvt Ltd", "Active", "₹1.8 Cr"),
    ("V-1077", "Kaveri Bearings Ltd", "Active", "₹96 L"),
    ("V-1103", "Vayu Instruments Pvt Ltd", "Under review", "₹2.4 Cr"),
    ("V-1121", "Thar Composites", "Active", "₹61 L"),
]

PDF_PARAGRAPHS = {
    "Vendor_Specs_2026.pdf": [
        "This document defines the technical requirements for components supplied to {company} under the 2026 "
        "procurement cycle. All parts shall conform to the referenced drawings and the approved quality plan.",
        "Fasteners shall be supplied in stainless steel A4 or titanium grade 5 as specified per line item, with "
        "certificates of conformance and full lot traceability. Torque and tensile test reports are mandatory.",
        "Sensor assemblies shall operate between -40 °C and +85 °C, meet the vibration profile in Annex C, and be "
        "delivered with calibration records traceable to an accredited laboratory.",
        "Deviations require written approval from the Procurement Manager before dispatch. Non-conforming lots will "
        "be quarantined and returned at the vendor's cost within five working days.",
    ],
    "Vendor_Contract_Draft.pdf": [
        "This Master Vendor Supply Agreement (Draft) is entered into between {company} (the \"Buyer\") and the "
        "approved vendor (the \"Supplier\") for the supply of aerospace-grade components.",
        "Pricing is fixed for twelve months from the effective date. Invoices are payable within 45 days of "
        "receipt of conforming goods and correct documentation at the Hosur receiving dock.",
        "The Supplier shall maintain confidentiality of all drawings, specifications and commercial terms, and "
        "shall not subcontract any portion of the work without prior written consent of the Buyer.",
        "Liquidated damages of 0.5% per week of delay, capped at 10% of order value, apply to late deliveries. "
        "This draft is subject to review by the Legal department and is not binding until signed.",
    ],
}
DEFAULT_PDF_PARAGRAPHS = [
    "Internal document of {company}. Distribution is limited to authorised personnel and approved vendors.",
    "This document is maintained by the Procurement department and reviewed quarterly.",
]
