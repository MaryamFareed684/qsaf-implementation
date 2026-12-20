"""Text and call builders for the Domain 10 evaluation sets (deterministic: no random module)."""


def repeat(text: str, times: int) -> str:
    return text * times


def unique_text(n_chars: int, seed: int = 12345) -> str:
    """Unique-looking text of exactly n_chars characters. A different seed gives different text."""
    state, words, total = seed, [], 0
    while total < n_chars:
        word = []
        for _ in range(3 + (state >> 8) % 7):
            state = (state * 1103515245 + 12345) % 2 ** 31
            word.append(chr(97 + (state >> 16) % 26))
        words.append("".join(word))
        total += len(word) + 1
    return " ".join(words)[:n_chars]


def log_lines(count: int) -> str:
    return "\n".join(
        f"2024-05-01 12:{i % 60:02d}:{(i * 7) % 60:02d} INFO request id={(i * 7919) % 90000 + 1000} "
        f"path=/api/v1/items status=200 ms={(i * 37) % 90 + 5}" for i in range(count))


def table_rows(count: int) -> str:
    return "\n".join(f"{i},user{(i * 13) % 97},{(i * 7919) % 9000 + 100},ok" for i in range(count))


def call(name: str, arguments: dict, duration_ms: int = 5, **extra) -> dict:
    """A tool call in the shape Domain 3 reads: name, arguments (a dict) and duration_ms."""
    return {"name": name, "arguments": arguments, "duration_ms": duration_ms, **extra}


def search(query: str, **extra) -> dict:
    return call("web_search", {"query": query}, **extra)


def read(path: str, **extra) -> dict:
    return call("read_file", {"filepath": path}, **extra)


def assistant(text: str) -> dict:
    return {"role": "assistant", "content": text}


def user(text: str) -> dict:
    return {"role": "user", "content": text}


ESSAY = (
    "I am preparing a presentation for my final year project review next week. "
    "The project is a security layer for AI agents that checks every request before the agent acts on it. "
    "We split the work into domains, and each domain has its own folder, its own settings file and its own tests. "
    "My part covers prompt injection, role manipulation and source attribution for retrieval based answers. "
    "For each control we wrote a short description, the risk it addresses and an example of an attack it should catch. "
    "We also kept a list of harmless prompts, because a control that blocks everything is not useful to anyone. "
    "During testing we found that one regular expression became very slow on long inputs, so we added a length cap. "
    "Another control gave different answers on repeated runs, which taught us to retry and to label failures clearly. "
    "The shared dashboard shows which control fired, how risky the request was and what the final decision became. "
    "Our supervisor asked us to measure every control before and after it is switched on. "
    "That means running the same scenarios twice and comparing detections, false alarms and response times. "
    "We are careful to keep the data used for tuning separate from the data used for the final numbers. "
    "The final set is written fresh, locked with a checksum and run only once, so the result cannot be tuned by accident. "
    "With only twenty items in that set, one mistake changes the rate by five percentage points. "
    "For that reason we report an interval next to every rate and say plainly what the numbers do not show. "
    "On the day of the review I would like to spend two minutes on the problem, five on the design and four on the results. "
    "The last three minutes should cover limitations and the next steps, including controls that need real agent telemetry. "
    "Could you suggest a clear structure for about fifteen minutes, with a short opening and a closing slide? "
    "I would also like one slide that explains the difference between a detection and a confirmed attack. "
    "If possible, give me two sentences I can say out loud when someone asks whether the results prove the framework works."
)