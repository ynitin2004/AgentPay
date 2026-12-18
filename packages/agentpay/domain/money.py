"""``Money``: an integer amount in minor units plus an ISO 4217 currency (ADR-007, ADR-017).

Decisions:

- **Integer minor units only.** ``amount_minor`` is a Python ``int``. ``bool``, ``float``,
  ``Decimal`` and every other type are refused, so no float path reaches an authoritative
  amount. The upper bound is PostgreSQL ``BIGINT`` (``2**63 - 1``), the column type.
- **Two types, one rule each.** ``Money`` allows ``0 <= amount_minor``: limits, bucket
  counters and remaining headroom can be zero. ``PurchaseAmount`` is a ``Money`` that also
  requires ``amount_minor > 0`` (plan A4 "positive amounts"), so code that takes a
  ``PurchaseAmount`` cannot be handed a zero or negative purchase. No negative ``Money``
  can be constructed at all.
- **Currency.** The constructor accepts only the canonical form: three upper-case ASCII
  letters that are in ``SUPPORTED_CURRENCIES``. Transport input goes through
  ``parse_currency`` / ``parse_money`` / ``parse_purchase_amount``, which upper-case the
  code first, so ``"inr"`` and ``"INR"`` give the same value (and the same request hash,
  M2-06). Non-ASCII letters are refused before upper-casing so that Unicode case mapping
  cannot turn a foreign string into a supported code.
- **No cross-currency operations.** ``+``, ``-``, ``<``, ``<=``, ``>``, ``>=`` and
  ``compare`` raise ``MoneyError(CURRENCY_MISMATCH)`` when currencies differ (no FX, plan
  §2). ``==`` is value identity, not a magnitude comparison: it is ``False`` across
  currencies, so values stay usable as dict keys and in sets.
- **Operations.** Only what budget and policy checks need: add, subtract (refused when the
  result would be negative), and ordering. No multiplication, division or rounding.
  ``PurchaseAmount`` arithmetic returns plain ``Money``.
- **Transport amounts.** ``parse_amount_minor`` accepts a JSON integer or a string of
  decimal digits (``"0"`` or no leading zero; no sign, whitespace, fraction or exponent),
  and converts the string with ``int`` on ASCII digits only, never through ``float``.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Final, Self

BIGINT_MAX: Final = 2**63 - 1
MAX_WIRE_AMOUNT_MINOR: Final = 2**53 - 1
"""The largest amount the API accepts or stores (API_SPEC §1.7, ADR-081): exact in IEEE-754
clients. ``Money`` itself allows up to ``BIGINT_MAX`` for internal sums."""

# The closed set of currencies the domain accepts. One constant so that adding a currency
# is a single reviewed change. Open question Q11 (DECISIONS.md) asks whether INR is the
# only MVP currency; USD is here because the plan names INR and USD as separate budgets.
SUPPORTED_CURRENCIES: Final = frozenset({"INR", "USD"})


class MoneyErrorCode(StrEnum):
    INVALID_AMOUNT = "invalid_amount"
    AMOUNT_OUT_OF_RANGE = "amount_out_of_range"
    INVALID_CURRENCY = "invalid_currency"
    UNSUPPORTED_CURRENCY = "unsupported_currency"
    CURRENCY_MISMATCH = "currency_mismatch"


class MoneyError(ValueError):
    def __init__(self, code: MoneyErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code
        self.detail = detail


def _is_ascii_digits(text: str) -> bool:
    return text.isascii() and text.isdigit()


def _check_amount(amount_minor: object) -> int:
    # bool is a subclass of int; refuse it explicitly.
    if type(amount_minor) is not int:
        raise MoneyError(
            MoneyErrorCode.INVALID_AMOUNT,
            f"amount_minor must be an int, not {type(amount_minor).__name__}",
        )
    if amount_minor < 0 or amount_minor > BIGINT_MAX:
        raise MoneyError(
            MoneyErrorCode.AMOUNT_OUT_OF_RANGE,
            "amount_minor must be between 0 and 2**63 - 1",
        )
    return amount_minor


def _check_currency(currency: object) -> str:
    if type(currency) is not str or len(currency) != 3 or not currency.isascii():
        raise MoneyError(MoneyErrorCode.INVALID_CURRENCY, "currency must be three ASCII letters")
    if not (currency.isalpha() and currency.isupper()):
        raise MoneyError(
            MoneyErrorCode.INVALID_CURRENCY,
            "currency must be three upper-case ASCII letters",
        )
    if currency not in SUPPORTED_CURRENCIES:
        raise MoneyError(
            MoneyErrorCode.UNSUPPORTED_CURRENCY, f"currency {currency} is not supported"
        )
    return currency


class Money:
    """A non-negative amount in integer minor units of one supported currency."""

    __slots__ = ("_amount_minor", "_currency")

    _amount_minor: int
    _currency: str

    def __init__(self, amount_minor: int, currency: str) -> None:
        # Re-running __init__ on a built value would rewrite it (and its hash while it is a
        # dict or set key); defect M2-03-QA-1. Copy and pickle build a fresh instance via
        # __reduce__, so they never reach this branch.
        if hasattr(self, "_amount_minor"):
            raise AttributeError(f"{type(self).__name__} is immutable")
        object.__setattr__(self, "_amount_minor", _check_amount(amount_minor))
        object.__setattr__(self, "_currency", _check_currency(currency))

    @property
    def amount_minor(self) -> int:
        return self._amount_minor

    @property
    def currency(self) -> str:
        return self._currency

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._amount_minor}, {self._currency!r})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return (self._amount_minor, self._currency) == (
            other._amount_minor,
            other._currency,
        )

    def __hash__(self) -> int:
        return hash((self._amount_minor, self._currency))

    def __reduce__(self) -> tuple[type[Self], tuple[int, str]]:
        return (type(self), (self._amount_minor, self._currency))

    def _same_currency(self, other: Money) -> None:
        if self._currency != other._currency:
            raise MoneyError(
                MoneyErrorCode.CURRENCY_MISMATCH,
                f"cannot combine {self._currency} with {other._currency}",
            )

    def compare(self, other: Money) -> int:
        """Return -1, 0 or 1. Raises ``MoneyError`` if the currencies differ."""
        self._same_currency(other)
        return (self._amount_minor > other._amount_minor) - (
            self._amount_minor < other._amount_minor
        )

    def __lt__(self, other: Money) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return self.compare(other) < 0

    def __le__(self, other: Money) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return self.compare(other) <= 0

    def __gt__(self, other: Money) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return self.compare(other) > 0

    def __ge__(self, other: Money) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return self.compare(other) >= 0

    def __add__(self, other: Money) -> Money:
        if not isinstance(other, Money):
            return NotImplemented
        self._same_currency(other)
        return Money(self._amount_minor + other._amount_minor, self._currency)

    def __sub__(self, other: Money) -> Money:
        """Subtract; raises ``MoneyError`` if the result would be negative."""
        if not isinstance(other, Money):
            return NotImplemented
        self._same_currency(other)
        return Money(self._amount_minor - other._amount_minor, self._currency)


class PurchaseAmount(Money):
    """A ``Money`` whose amount is strictly positive: the amount of a purchase request."""

    __slots__ = ()

    def __init__(self, amount_minor: int, currency: str) -> None:
        super().__init__(amount_minor, currency)
        if self._amount_minor == 0:
            raise MoneyError(
                MoneyErrorCode.AMOUNT_OUT_OF_RANGE, "a purchase amount must be positive"
            )


def parse_currency(value: object) -> str:
    """Normalise a transport currency code to upper case and validate it."""
    if type(value) is not str or not value.isascii():
        raise MoneyError(MoneyErrorCode.INVALID_CURRENCY, "currency must be three ASCII letters")
    return _check_currency(value.upper())


def parse_amount_minor(value: object) -> int:
    """Accept a JSON integer or a canonical decimal-digit string; never via ``float``."""
    if type(value) is int:
        return _check_amount(value)
    if type(value) is not str:
        raise MoneyError(
            MoneyErrorCode.INVALID_AMOUNT,
            f"amount_minor must be an integer, not {type(value).__name__}",
        )
    # BIGINT_MAX has 19 digits; the length check also bounds the work int() does.
    if not _is_ascii_digits(value) or len(value) > 19 or (len(value) > 1 and value[0] == "0"):
        raise MoneyError(
            MoneyErrorCode.INVALID_AMOUNT,
            "amount_minor must be a decimal integer without sign, fraction or exponent",
        )
    return _check_amount(int(value))


def parse_money(amount_minor: object, currency: object) -> Money:
    return Money(parse_amount_minor(amount_minor), parse_currency(currency))


def parse_purchase_amount(amount_minor: object, currency: object) -> PurchaseAmount:
    return PurchaseAmount(parse_amount_minor(amount_minor), parse_currency(currency))
