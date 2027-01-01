"""A few yes-or-no questions that hide the risks a business can't have."""
from .catalog import RISKS


def _area(*areas, but=()):
    return [f for f, r in RISKS.items() if r["Area"] in areas and f not in but]


WINDOWS_SERVERS = _area("Windows domain")
QUESTIONS = [  # (name, question, risks that disappear if the answer is no)
    ("staff", "Does anyone else work in the business?",
     ["Shared accounts", "Too much access", "Old accounts left open", "New job, old access", "Insider misuse", "Staff scared to own up", "Payroll change scam",
      "Fake boss or supplier", "Weak ID checks at the IT help desk", "Fake job applicants", "AI research on your staff", "Staff approve their own expenses",
      "Strangers following staff in", "Too many alerts", "Ex-staff own your social media", "Key files owned by one person", "Internal emails trusted without checks",
      "Staff-made apps nobody checks", "Anyone can create groups"]),
    ("office", "Do you have an office, shop or other building?",
     _area("Buildings and machines", but=("Unlocked screens", "Fire or water damage", "No backup power")) +
     ["Private papers left at the printer", "Unknown devices on the network", "One flat network", "Network addresses used up", "Jumping between separate networks (VLAN hopping)",
      "Network switch flooded", "Device copies an approved one", "Fake IPv6 router", "Fake answers on the office network", "Fake device redirects the network",
      "Open shared folders", "Website used to reach office devices (DNS rebinding)", "Wi-Fi knocked offline on purpose", "Fake Wi-Fi hotspot"]),
    ("machines", "Do you run factory machines, or door, heating or alarm systems?",
     ["Factory kit on the office network", "Machine controls changed without approval", "Safety systems rely on office IT", "No backup of machine settings",
      "Building controls open remotely", "Engineer laptops plugged in everywhere", "Unchecked machine firmware", "Sensor readings trusted blindly",
      "No way to run machines by hand", "Updates stop important machines", "Machine alarms can be switched off"]),
    ("health", "Do you handle medical records or devices?", _area("Healthcare")),
    ("payments", "Do you take payments, or sell gift cards or points?", _area("Payments") + ["Card-stealing code at checkout"]),
    ("calls", "Do you take customer calls or run a support desk?", _area("Phones and support", but=("Old phone numbers still linked",))),
    ("code", "Do you write or pay for your own software?", _area("Building software") + ["AI-written code nobody checked", "AI invents software packages", "Lookalike code packages",
                                                                                         "Not knowing what's in your software", "Memory bugs", "Two requests at once"]),
    ("mobile", "Do you have your own mobile app?", _area("Mobile apps") + ["Secrets inside mobile apps"]),
    ("servers", "Do you run your own servers?",
     _area("Servers", but=("Hosting account taken over", "Surprise admin account", "Hidden scheduled jobs", "Stolen server login keys", "Private files left on the website",
                           "Wrong file permissions", "Website defaced", "Security certificate runs out", "Storage fills up", "Clocks don't match", "Security switched off",
                           "Database open to the internet", "Hidden back door on the website"))),
    ("windows", "Do staff log in through a Windows company server (Active Directory)?", WINDOWS_SERVERS),
    ("cloud", "Do you use Amazon, Google or Microsoft cloud servers or storage?",
     _area("Cloud", but=("Leaked API keys", "Risky connected apps", "Build system hijacked", "Old sharing links")) + ["Keys stored next to the data"]),
    ("containers", "Do you use Docker or Kubernetes?", _area("Containers") + ["Container controls left open", "Escape from a container", "Out-of-date containers"]),
    ("google", "Do you use Google Workspace for email or files?", _area("Google Workspace")),
    ("microsoft", "Do you use Microsoft 365 for email or files?", _area("Microsoft 365")),
    ("ai", "Do you build or run AI that talks to customers or acts by itself?",
     _area("AI", but=("Private data pasted into chatbots", "AI-written code nobody checked", "Unsafe AI plug-ins and connectors", "AI invents software packages",
                      "Trusting wrong AI answers", "AI note-takers in private meetings", "AI company keeps your prompts", "Unsafe files made by AI",
                      "AI fooled by altered images or sound"))),
]


def hidden(answers):
    """{risk: the question that hid it}"""
    return {f: q for name, q, flaws in QUESTIONS if answers.get(name) == "no" for f in flaws}
