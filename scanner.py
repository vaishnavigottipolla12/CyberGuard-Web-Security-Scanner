import requests
from urllib.parse import urlparse


# ========================================
# SECURITY HEADERS TO CHECK
# ========================================

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy"
]


# ========================================
# SECURITY HEADER RECOMMENDATIONS
# ========================================

HEADER_RECOMMENDATIONS = {

    "Content-Security-Policy":
        "Configure a Content-Security-Policy header on the web server to control which resources the browser is allowed to load.",

    "X-Content-Type-Options":
        "Configure the X-Content-Type-Options header with the value 'nosniff' to prevent MIME-type sniffing.",

    "X-Frame-Options":
        "Configure the X-Frame-Options header with an appropriate value such as 'DENY' or 'SAMEORIGIN' to reduce clickjacking risks.",

    "Strict-Transport-Security":
        "Configure HTTP Strict Transport Security (HSTS) to force browsers to use HTTPS.",

    "Referrer-Policy":
        "Configure a suitable Referrer-Policy header to control how referrer information is shared.",

    "Permissions-Policy":
        "Configure a Permissions-Policy header to restrict access to sensitive browser features."
}


# ========================================
# NORMALIZE URL
# ========================================

def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):

        url = "https://" + url

    return url


# ========================================
# GET RISK LEVEL
# ========================================

def get_risk_level(score):

    if score >= 80:

        return "LOW"

    elif score >= 50:

        return "MEDIUM"

    else:

        return "HIGH"


# ========================================
# MAIN SCANNER
# ========================================

def scan_website(url):

    url = normalize_url(url)


    # ========================================
    # INITIAL RESULTS
    # ========================================

    results = {

        "target": url,

        "score": 100,

        "risk": "LOW",

        "https": False,

        "headers": {},

        "findings": []

    }


    # ========================================
    # CHECK HTTPS
    # ========================================

    parsed_url = urlparse(url)

    if parsed_url.scheme.lower() == "https":

        results["https"] = True

    else:

        results["https"] = False

        results["findings"].append({

            "issue": "HTTPS Not Enabled",

            "severity": "HIGH",

            "description":
                "The target website is using HTTP instead of HTTPS.",

            "recommendation":
                "Enable HTTPS and redirect HTTP requests to HTTPS."

        })

        results["score"] -= 25


    # ========================================
    # SEND HTTP REQUEST
    # ========================================

    try:

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent":
                    "Web-Security-Misconfiguration-Scanner/1.0"
            }
        )


    except requests.exceptions.SSLError:

        results["findings"].append({

            "issue": "SSL/TLS Certificate Problem",

            "severity": "HIGH",

            "description":
                "The HTTPS connection could not be securely verified.",

            "recommendation":
                "Verify that the website has a valid and correctly configured SSL/TLS certificate."

        })

        results["score"] -= 25

        results["risk"] = get_risk_level(
            results["score"]
        )

        return results


    except requests.exceptions.RequestException as error:

        results["findings"].append({

            "issue": "Website Connection Failed",

            "severity": "HIGH",

            "description":
                "The scanner could not establish a connection with the target website.",

            "recommendation":
                "Verify that the website is reachable and that the URL is correct."

        })

        results["score"] -= 30

        results["risk"] = get_risk_level(
            results["score"]
        )

        return results


    # ========================================
    # CHECK SECURITY HEADERS
    # ========================================

    response_headers = response.headers


    for header in SECURITY_HEADERS:

        if header in response_headers:

            results["headers"][header] = "Present"

        else:

            results["headers"][header] = "Missing"


            # ========================================
            # ADD FINDING
            # ========================================

            results["findings"].append({

                "issue":
                    f"{header} Missing",

                "severity":
                    "MEDIUM",

                "description":
                    f"The {header} security header is missing from the HTTP response.",

                "recommendation":
                    HEADER_RECOMMENDATIONS.get(
                        header,
                        f"Configure the {header} security header."
                    )

            })

            results["score"] -= 8


    # ========================================
    # CHECK SERVER INFORMATION DISCLOSURE
    # ========================================

    if "Server" in response_headers:

        server_value = response_headers.get(
            "Server",
            ""
        )


        if server_value:

            results["findings"].append({

                "issue":
                    "Server Information Disclosure",

                "severity":
                    "LOW",

                "description":
                    f"The server response exposes server information: {server_value}",

                "recommendation":
                    "Hide or minimize unnecessary server version information in HTTP response headers."

            })

            results["score"] -= 5


    # ========================================
    # CHECK X-POWERED-BY
    # ========================================

    if "X-Powered-By" in response_headers:

        powered_by = response_headers.get(
            "X-Powered-By",
            ""
        )


        if powered_by:

            results["findings"].append({

                "issue":
                    "Technology Information Disclosure",

                "severity":
                    "LOW",

                "description":
                    f"The X-Powered-By header exposes technology information: {powered_by}",

                "recommendation":
                    "Remove the X-Powered-By header to reduce unnecessary technology information disclosure."

            })

            results["score"] -= 5


    # ========================================
    # PREVENT SCORE BELOW ZERO
    # ========================================

    if results["score"] < 0:

        results["score"] = 0


    # ========================================
    # CALCULATE FINAL RISK
    # ========================================

    results["risk"] = get_risk_level(
        results["score"]
    )


    # ========================================
    # RETURN RESULTS
    # ========================================

    return results