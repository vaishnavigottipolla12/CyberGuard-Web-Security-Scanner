from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER


def generate_report(results, filename):

    # ========================================
    # CREATE PDF DOCUMENT
    # ========================================

    document = SimpleDocTemplate(
        filename,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = styles["Title"]
    title_style.alignment = TA_CENTER

    heading_style = styles["Heading2"]
    normal_style = styles["BodyText"]

    content = []


    # ========================================
    # TITLE
    # ========================================

    content.append(
        Paragraph(
            "Web Security Assessment Report",
            title_style
        )
    )

    content.append(Spacer(1, 20))


    # ========================================
    # TARGET INFORMATION
    # ========================================

    content.append(
        Paragraph(
            "<b>Target Website:</b> "
            + str(results.get("target", "Unknown")),
            normal_style
        )
    )

    content.append(Spacer(1, 8))


    content.append(
        Paragraph(
            "<b>Security Score:</b> "
            + str(results.get("score", 0))
            + "/100",
            normal_style
        )
    )

    content.append(Spacer(1, 8))


    content.append(
        Paragraph(
            "<b>Risk Level:</b> "
            + str(results.get("risk", "Unknown")),
            normal_style
        )
    )

    content.append(Spacer(1, 8))


    # ========================================
    # HTTPS STATUS
    # ========================================

    https_status = (
        "Enabled"
        if results.get("https")
        else "Not Enabled"
    )

    content.append(
        Paragraph(
            "<b>HTTPS Status:</b> "
            + https_status,
            normal_style
        )
    )

    content.append(Spacer(1, 20))


    # ========================================
    # SECURITY HEADERS
    # ========================================

    content.append(
        Paragraph(
            "Security Headers",
            heading_style
        )
    )

    content.append(Spacer(1, 10))


    header_data = [
        ["Security Header", "Status"]
    ]


    for header, status in results.get(
        "headers", {}
    ).items():

        header_data.append(
            [header, status]
        )


    if len(header_data) == 1:

        header_data.append(
            ["No headers checked", "-"]
        )


    header_table = Table(
        header_data,
        colWidths=[300, 150]
    )


    header_table.setStyle(
        TableStyle([

            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.lightgrey
            ),

            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.black
            ),

            (
                "GRID",
                (0, 0),
                (-1, -1),
                1,
                colors.black
            ),

            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),

            (
                "ALIGN",
                (1, 0),
                (1, -1),
                "CENTER"
            ),

            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            )

        ])
    )


    content.append(header_table)

    content.append(Spacer(1, 25))


    # ========================================
    # SECURITY FINDINGS
    # ========================================

    content.append(
        Paragraph(
            "Security Findings",
            heading_style
        )
    )

    content.append(Spacer(1, 10))


    findings = results.get(
        "findings",
        []
    )


    if not findings:

        content.append(
            Paragraph(
                "No security misconfigurations detected.",
                normal_style
            )
        )


    else:

        for number, finding in enumerate(
            findings,
            start=1
        ):

            content.append(
                Paragraph(
                    f"<b>{number}. "
                    f"{finding.get('issue', 'Unknown')}</b>",
                    normal_style
                )
            )

            content.append(
                Spacer(1, 5)
            )


            content.append(
                Paragraph(
                    "<b>Severity:</b> "
                    + str(
                        finding.get(
                            "severity",
                            "Unknown"
                        )
                    ),
                    normal_style
                )
            )


            content.append(
                Spacer(1, 5)
            )


            content.append(
                Paragraph(
                    "<b>Description:</b> "
                    + str(
                        finding.get(
                            "description",
                            "No description available."
                        )
                    ),
                    normal_style
                )
            )


            content.append(
                Spacer(1, 5)
            )


            content.append(
                Paragraph(
                    "<b>Recommendation:</b> "
                    + str(
                        finding.get(
                            "recommendation",
                            "No recommendation available."
                        )
                    ),
                    normal_style
                )
            )


            content.append(Spacer(1, 15))


    # ========================================
    # FOOTER INFORMATION
    # ========================================

    content.append(Spacer(1, 20))

    content.append(
        Paragraph(
            "Generated by Web Security "
            "Misconfiguration Detector",
            normal_style
        )
    )


    # ========================================
    # BUILD PDF
    # ========================================

    document.build(content)