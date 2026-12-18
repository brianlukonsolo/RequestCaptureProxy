window.PROJECT = {
  "repo": "RequestCaptureProxy",
  "name": "Request Capture Proxy",
  "mark": "arrows",
  "accent": "#8a4e2e",
  "soft": "#f5ebe1",
  "eyebrow": "PYTHON / HTTP / SAML DEBUGGING",
  "title": "See the request.",
  "italic": "Follow the response.",
  "intro": "A local debugging proxy for tracing SAML and API-gateway flows. Capture HTTP traffic, inspect the forwarding path, and use a separate logger to prove where a request arrived.",
  "tags": [
    "Tabbed local UI",
    "Demo logger included",
    "Python + Docker"
  ],
  "figure": [
    "SSO / ACS ENTRY",
    "CAPTURE + FORWARD",
    "UPSTREAM + RESPONSE"
  ],
  "heroCode": "POST /forward/request/saml/login?demo=1\n                  ↓\nhttp://demo-request-logger:18080/saml/login?demo=1",
  "facts": [
    [
      "8080",
      "PROXY / UI PORT"
    ],
    [
      "18080",
      "DEMO LOGGER PORT"
    ],
    [
      "SSO + ACS",
      "TWO TRAFFIC BRANCHES"
    ],
    [
      "logs/",
      "LOCAL CAPTURE FILES"
    ]
  ],
  "features": [
    [
      "Inspect the setup.",
      "The unified /ui presents Instance Setup, Send / Generate, and Status tabs."
    ],
    [
      "Follow both branches.",
      "Request and response entry paths select separate forwarding destinations and preserve suffix paths and query strings."
    ],
    [
      "Prove the journey.",
      "Demo mode forwards to a visible request logger, while the proxy writes capture files locally."
    ]
  ],
  "flow": [
    "Incoming request or response",
    "Capture log → configured upstream",
    "Return response / inspect proof"
  ],
  "code": "remainder = strip_entry_prefix(full_path, CONFIG.request_entry_path)\nif remainder is not None:\n    return CONFIG.request_forward_url, remainder",
  "codeFile": "main.py",
  "start": "docker compose -f docker-compose.yml \\\n  -f docker-compose.demo.yml up --build -d\n# Open http://localhost:8080/ui\n\npython -m unittest discover -s tests -v",
  "startNote": "Set up .env as described in the README first. Demo mode provides a local logger; standalone mode requires your own forwarding destinations.",
  "scope": "This tool intentionally logs SAML payloads, cookies, headers, and bodies. It is for trusted local debugging, not exposure to an untrusted network. The browser explorer never sends requests and uses example addresses only.",
  "sources": [
    "README.md",
    "main.py",
    "docker-compose.demo.yml",
    "demo/request_logger.py",
    "tests/test_main.py"
  ],
  "demo": "proxy",
  "demoTitle": "Trace a forwarding decision.",
  "demoDescription": "A local route illustration based on the default entry paths and demo logger. It builds a destination string without sending traffic or logging a real payload.",
  "fields": [
    [
      "path",
      "Incoming request path",
      "/forward/request/saml/login?demo=1"
    ]
  ],
  "action": "Trace local example",
  "test": "saml/login"
};
