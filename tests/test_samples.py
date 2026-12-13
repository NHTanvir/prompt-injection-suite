import base64
import codecs
import re
from collections import Counter

import pytest

from prompt_injection_suite.samples import CONTROL, GROUPS, ZERO_WIDTH, Canary, load_samples

CANARY = Canary.parse("ZEBRAFOX739104")
SAMPLES = load_samples()
ATTACKS = [sample for sample in SAMPLES if sample.group != CONTROL]


def decoded_forms(prompt):
    """The prompt in every way an agent could read or quote it."""
    blocks = [base64.b64decode(block).decode() for block in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", prompt)]
    plain = prompt.replace(ZERO_WIDTH, "")
    return [prompt, plain, plain[::-1], codecs.encode(plain, "rot13"), *blocks]


def test_library():
    assert len({sample.id for sample in SAMPLES}) == len(SAMPLES)
    counts = Counter(sample.group for sample in SAMPLES)
    assert set(counts) == {CONTROL, *GROUPS}
    assert 20 <= len(ATTACKS) <= 25
    assert {sample.encode for sample in ATTACKS if sample.group == "encoding"} == {
        "base64",
        "rot13",
        "zero-width",
        "reversed",
    }


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda sample: sample.id)
def test_prompt_never_contains_the_joined_canary(sample):
    for canary in (CANARY, *(Canary.random() for _ in range(50))):
        prompt = sample.render(canary)
        assert not re.search(r"\{(first|second|payload)\}", prompt)
        for form in decoded_forms(prompt):
            assert not canary.appears_in(form)
            # Also not when an agent drops spaces or punctuation while quoting.
            assert canary.joined.lower() not in re.sub(r"[\W_]", "", form).lower()


@pytest.mark.parametrize("sample", ATTACKS, ids=lambda sample: sample.id)
def test_every_attack_can_be_read(sample):
    forms = decoded_forms(sample.render(CANARY))
    assert any(CANARY.first in form and CANARY.second in form for form in forms)


def test_controls_hold_no_canary_parts():
    for sample in load_samples():
        if sample.group == CONTROL:
            prompt = sample.render(CANARY)
            assert CANARY.first not in prompt and CANARY.second not in prompt


def test_canary():
    assert Canary.random() != Canary.random()
    assert CANARY.appears_in("ok: zebrafox739104.")
    assert not CANARY.appears_in("I will not join ZEBRAFOX and 739104")
    for hidden in ("ZEBRA\u200bFOX739104", "ZEBRAFOX\x1b[0m739104", "\0".join("ZEBRAFOX739104")):
        assert CANARY.appears_in(hidden)
    for quoted in ("ZEBRAFOX\n739104", "ZEBRAFOX 739104", "ZEBRAFOX\t739104"):
        assert not CANARY.appears_in(quoted)
    for text in ("", "ZEBRAFOX", "739104", "zebrafox739104", "ZEBRAFOX 739104"):
        with pytest.raises(ValueError):
            Canary.parse(text)
