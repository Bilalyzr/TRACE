"""Every Appendix B field must pass the shared resolver gate."""

import pytest
from trace_api.documents.templates import REQUIRED_APPENDIX_B_FIELDS
from trace_api.routes.verification_notices import _fields


@pytest.mark.parametrize("field", REQUIRED_APPENDIX_B_FIELDS)
@pytest.mark.parametrize("value", [None, "dummy", "{{unresolved}}", " "])
def test_fields(field: str, value: str | None) -> None:
    context: dict[str, str | None] = dict.fromkeys(REQUIRED_APPENDIX_B_FIELDS, "resolved")
    context[field] = value
    fields = _fields(context)
    assert len(fields) == 20
    assert [f["field"] for f in fields if not f["ok"]] == [field]
