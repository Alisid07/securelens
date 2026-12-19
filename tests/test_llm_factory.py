import pytest

from securelens.llm import create_llm_client
from securelens.llm.mock_client import MockLLMClient


def test_mock_provider_is_available_without_external_dependencies():
    assert isinstance(create_llm_client("mock"), MockLLMClient)


def test_unknown_provider_is_not_silently_replaced_with_mock():
    with pytest.raises(ValueError, match="Unsupported LLM provider"):
        create_llm_client("not-a-provider")
