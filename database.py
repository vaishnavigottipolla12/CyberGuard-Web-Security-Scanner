import sqlite3


# ========================================
# DATABASE NAME
# ========================================

DATABASE_NAME = "security_scans.db"


# ========================================
# CREATE DATABASE AND TABLE
# ========================================

def create_database():

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            target TEXT NOT NULL,

            score INTEGER,

            risk TEXT,

            https_status TEXT,

            scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP

        )
    """)

    connection.commit()

    connection.close()


# ========================================
# SAVE SCAN RESULT
# ========================================

def save_scan(target, score, risk, https_status):

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scans
        (
            target,
            score,
            risk,
            https_status
        )

        VALUES (?, ?, ?, ?)
    """, (
        target,
        score,
        risk,
        https_status
    ))

    connection.commit()

    connection.close()


# ========================================
# GET SCAN HISTORY
# ========================================

def get_scan_history():

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            target,
            score,
            risk,
            https_status,
            scan_date

        FROM scans

        ORDER BY id DESC
    """)

    scans = cursor.fetchall()

    connection.close()

    return scans


# ========================================
# GET DASHBOARD DATA
# ========================================

def get_dashboard_data():

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()


    # ----------------------------------------
    # TOTAL SCANS
    # ----------------------------------------

    cursor.execute("""
        SELECT COUNT(*)
        FROM scans
    """)

    total_scans = cursor.fetchone()[0]


    # ----------------------------------------
    # LOW RISK SCANS
    # ----------------------------------------

    cursor.execute("""
        SELECT COUNT(*)
        FROM scans

        WHERE risk = 'LOW'
    """)

    low_risk = cursor.fetchone()[0]


    # ----------------------------------------
    # MEDIUM RISK SCANS
    # ----------------------------------------

    cursor.execute("""
        SELECT COUNT(*)
        FROM scans

        WHERE risk = 'MEDIUM'
    """)

    medium_risk = cursor.fetchone()[0]


    # ----------------------------------------
    # HIGH RISK SCANS
    # ----------------------------------------

    cursor.execute("""
        SELECT COUNT(*)
        FROM scans

        WHERE risk = 'HIGH'
    """)

    high_risk = cursor.fetchone()[0]


    # ----------------------------------------
    # AVERAGE SECURITY SCORE
    # ----------------------------------------

    cursor.execute("""
        SELECT AVG(score)
        FROM scans
    """)

    average_score = cursor.fetchone()[0]


    connection.close()


    # ----------------------------------------
    # HANDLE EMPTY DATABASE
    # ----------------------------------------

    if average_score is None:

        average_score = 0


    # ----------------------------------------
    # RETURN DASHBOARD DATA
    # ----------------------------------------

    return {

        "total_scans": total_scans,

        "low_risk": low_risk,

        "medium_risk": medium_risk,

        "high_risk": high_risk,

        "average_score": round(
            average_score,
            2
        )
    }


# ========================================
# TEST DATABASE
# ========================================

if __name__ == "__main__":

    create_database()

    print()
    print("======================================")
    print("       DATABASE TEST")
    print("======================================")

    print()
    print("Database:", DATABASE_NAME)

    print()
    print("Database created successfully.")

    print()
    print("======================================")