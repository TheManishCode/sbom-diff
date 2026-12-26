"""SPDX expressions decide whether a licence ban applies, so the reading is tested apart from the policy."""

import pytest

from sbomdiff.licences import ExpressionError, forbidden_in, parse


def test_and_requires_every_term_so_one_banned_term_is_enough():
    assert forbidden_in("MIT AND GPL-3.0-only", ("GPL-3.0-only",)) == "GPL-3.0-only"


def test_or_offers_a_choice_so_a_permitted_option_clears_it():
    assert forbidden_in("MIT OR GPL-3.0-only", ("GPL-3.0-only",)) is None


def test_or_with_every_option_banned_leaves_no_choice():
    assert forbidden_in("GPL-3.0-only OR AGPL-3.0-only", ("GPL-3.0-only", "AGPL-3.0-only")) == "GPL-3.0-only"


def test_and_binds_tighter_than_or():
    assert parse("MIT OR GPL-3.0-only AND BSD-3-Clause") == (
        "or",
        (("licence", "MIT"), ("and", (("licence", "GPL-3.0-only"), ("licence", "BSD-3-Clause")))),
    )


def test_parentheses_restore_the_choice_inside_a_conjunction():
    assert forbidden_in("(MIT OR GPL-3.0-only) AND BSD-3-Clause", ("GPL-3.0-only",)) is None


def test_an_exception_is_reported_with_the_licence_it_modifies():
    assert forbidden_in("GPL-2.0-only WITH Classpath-exception-2.0", ("GPL-2.0-only",)) == (
        "GPL-2.0-only WITH Classpath-exception-2.0"
    )


def test_a_plain_licence_id_is_read_as_itself():
    assert forbidden_in("GPL-3.0-only", ("GPL-3.0-only",)) == "GPL-3.0-only"
    assert forbidden_in("MIT", ("GPL-3.0-only",)) is None


@pytest.mark.parametrize("text", ["MIT OR", "(MIT", "MIT GPL-3.0-only", "OR MIT", "", "MIT WITH"])
def test_text_that_is_not_an_expression_is_rejected_rather_than_guessed(text):
    with pytest.raises(ExpressionError):
        parse(text)


def test_unreadable_text_falls_back_to_one_opaque_label():
    assert forbidden_in("MIT OR", ("MIT OR",)) == "MIT OR"
    assert forbidden_in("MIT OR", ("MIT",)) is None
