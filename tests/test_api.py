# Integration tests for the Flask REST API (using Flask test client).
#
# Test cases:
#   - POST /api/v1/scan/url returns 200 with label and confidence
#   - POST /api/v1/scan/url returns 422 for a missing / malformed URL
#   - POST /api/v1/scan/text returns 200 with label and confidence
#   - POST /api/v1/report returns 201 and stores the record
#   - GET  /api/v1/history returns a list
