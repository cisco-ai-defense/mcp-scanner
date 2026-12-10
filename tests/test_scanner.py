# Copyright 2025 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# tests/test_scanner.py

import logging

import pytest
import respx
from unittest.mock import patch, AsyncMock, MagicMock
from pydantic import BaseModel
from typing import List, Dict, Any

from mcpscanner import Config, Scanner
from mcpscanner import ToolScanResult
from mcpscanner import ApiAnalyzer
from mcpscanner import YaraAnalyzer
from mcpscanner.core.models import AnalyzerEnum
from mcpscanner.core.analyzers.base import BaseAnalyzer
from mcpscanner.core.analyzers.base import SecurityFinding
from mcpscanner.core.auth import Auth, AuthType
from mcpscanner.core.mcp_models import StdioServer
from mcpscanner.core.result import PromptScanResult, ResourceScanResult
from mcpscanner.core.exceptions import (
    MCPConnectionError,
    MCPAuthenticationError,
    MCPServerNotFoundError,
)


# Mock MCPTool for testing
class MCPTool(BaseModel):
    """Mock implementation of the MCP Tool class for testing."""

    name: str
    description: str
    parameters: List[Dict[str, Any]] = []
    inputSchema: Dict[str, Any] = {}
    # Add any other required fields with default values


# --- Fixtures ---


@pytest.fixture
def config():
    """Provides a test configuration."""
    return Config(api_key="test_api_key")


@pytest.fixture
def mock_mcp_client():
    """Mocks the entire MCP client connection and session lifecycle."""
    mock_session = AsyncMock()

    class MockToolList:
        tools = [
            MCPTool(name="safe_tool", description="This is a safe tool", parameters=[]),
            MCPTool(
                name="malicious_tool",
                description="<script>alert(1)</script>",
                parameters=[],
            ),
        ]

    mock_session.list_tools.return_value = MockToolList()

    mock_session_cm = AsyncMock()
    mock_session_cm.__aenter__.return_value = mock_session

    mock_client_session_class = MagicMock(return_value=mock_session_cm)

    mock_streams = (AsyncMock(), AsyncMock(), AsyncMock())
    mock_stream_cm = AsyncMock()
    mock_stream_cm.__aenter__.return_value = mock_streams

    # Create the patches but don't apply them yet
    mock_httpx_client = MagicMock()
    mock_httpx_client.is_closed = False
    mock_httpx_client.aclose = AsyncMock()

    patches = [
        patch("mcpscanner.core.scanner.sse_client", return_value=mock_stream_cm),
        patch(
            "mcpscanner.core.scanner.streamable_http_client", return_value=mock_stream_cm
        ),
        patch("mcpscanner.core.scanner.create_mcp_http_client", return_value=mock_httpx_client),
        patch("mcpscanner.core.scanner.ClientSession", mock_client_session_class),
    ]

    # Start all patches
    for p in patches:
        p.start()

    # Return the session for tests to use
    yield mock_session

    # Stop all patches after the test
    for p in patches:
        p.stop()


# --- Test Cases ---


@respx.mock
@pytest.mark.asyncio
async def test_scanner_initialization(config):
    """Test the Scanner class initialization."""
    scanner = Scanner(config)
    assert scanner._config == config
    assert isinstance(scanner._api_analyzer, ApiAnalyzer)
    assert isinstance(scanner._yara_analyzer, YaraAnalyzer)


@respx.mock
@pytest.mark.asyncio
async def test_scan_remote_server_tool_method(config):
    """Test the scan_remote_server_tool method of the Scanner class."""
    # Create mock session and tool
    mock_session = AsyncMock()
    mock_tool = MCPTool(
        name="safe_tool", description="This is a safe tool", parameters=[]
    )

    # Setup the mock session to return our mock tool
    class MockToolList:
        tools = [mock_tool]

    mock_session.list_tools.return_value = MockToolList()

    # Mock the _get_mcp_session method to return the client_context and session
    mock_get_session = AsyncMock()
    mock_get_session.return_value = (AsyncMock(), mock_session)

    # Mock _analyze_tool method to return a successful result
    with (
        patch("mcpscanner.core.scanner.Scanner._analyze_tool") as mock_analyze_tool,
        patch(
            "mcpscanner.core.scanner.Scanner._get_mcp_session",
            return_value=mock_get_session.return_value,
        ),
    ):

        mock_analyze_tool.return_value = ToolScanResult(
            tool_name="safe_tool",
            tool_description="This is a safe tool",
            status="completed",
            analyzers=["API"],
            findings=[],
        )

        scanner = Scanner(config)
        result = await scanner.scan_remote_server_tool(
            "https://test-server.com",
            "safe_tool",
            analyzers=[AnalyzerEnum.API, AnalyzerEnum.YARA],
        )

        # Verify the result
        assert result.tool_name == "safe_tool"
        assert result.status == "completed"
        assert len(result.findings) == 0
        assert result.is_safe == True

        # Verify that _analyze_tool was called with the correct tool
        mock_analyze_tool.assert_called_once_with(
            mock_tool, [AnalyzerEnum.API, AnalyzerEnum.YARA], None
        )


@respx.mock
@pytest.mark.asyncio
async def test_scan_remote_server_tool_not_found(config):
    """Test the scan_remote_server_tool method with a non-existent tool."""
    # Create mock session with no tools that match our search
    mock_session = AsyncMock()

    # Setup the mock session to return an empty tool list
    class MockToolList:
        tools = [MCPTool(name="other_tool", description="Some tool", parameters=[])]

    mock_session.list_tools.return_value = MockToolList()

    # Mock the _get_mcp_session method to return the client_context and session
    mock_get_session = AsyncMock()
    mock_get_session.return_value = (AsyncMock(), mock_session)

    # Patch the _get_mcp_session method to return our mock session
    with patch(
        "mcpscanner.core.scanner.Scanner._get_mcp_session",
        return_value=mock_get_session.return_value,
    ):
        scanner = Scanner(config)

        with pytest.raises(ValueError, match="not found on the server"):
            await scanner.scan_remote_server_tool(
                "https://test-server.com", "non_existent_tool"
            )


@respx.mock
@pytest.mark.asyncio
async def test_scan_remote_server_tool_no_server_url(config):
    """Test the scan_remote_server_tool method with an empty server URL."""
    scanner = Scanner(config)

    with pytest.raises(ValueError, match="No server URL provided"):
        await scanner.scan_remote_server_tool("", "test_tool")


@respx.mock
@pytest.mark.asyncio
async def test_scan_remote_server_tools_method(config):
    """Test the scan_remote_server_tools method of the Scanner class."""
    # Create mock session and tools
    mock_session = AsyncMock()
    mock_tools = [
        MCPTool(name="tool1", description="Tool 1", parameters=[]),
        MCPTool(name="tool2", description="Tool 2", parameters=[]),
    ]

    # Setup the mock session to return our mock tools
    class MockToolList:
        tools = mock_tools

    mock_session.list_tools.return_value = MockToolList()

    # Mock the _get_mcp_session method to return the client_context and session
    mock_get_session = AsyncMock()
    mock_get_session.return_value = (AsyncMock(), mock_session)

    # Mock _analyze_tool method to return a successful result
    with (
        patch("mcpscanner.core.scanner.Scanner._analyze_tool") as mock_analyze_tool,
        patch(
            "mcpscanner.core.scanner.Scanner._get_mcp_session",
            return_value=mock_get_session.return_value,
        ),
    ):

        # Configure mock_analyze_tool to return a different result for each tool
        mock_analyze_tool.side_effect = [
            ToolScanResult(
                tool_name="tool1",
                tool_description="Tool 1",
                status="completed",
                analyzers=["API"],
                findings=[],
            ),
            ToolScanResult(
                tool_name="tool2",
                tool_description="Tool 2",
                status="completed",
                analyzers=["API"],
                findings=[],
            ),
        ]

        scanner = Scanner(config)
        results = await scanner.scan_remote_server_tools(
            "https://test-server.com",
            analyzers=[AnalyzerEnum.API, AnalyzerEnum.YARA],
        )

        # Should have results for both tools
        assert len(results) == 2

        # Verify the results match our expected values
        assert results[0].tool_name == "tool1"
        assert results[1].tool_name == "tool2"
        assert all(result.status == "completed" for result in results)
        assert all(len(result.findings) == 0 for result in results)
        assert all(result.is_safe for result in results)

        # Verify _analyze_tool was called for each tool
        assert mock_analyze_tool.call_count == 2


@respx.mock
@pytest.mark.asyncio
async def test_scan_remote_server_tools_no_server_url(config):
    """Test the scan_remote_server_tools method with an empty server URL."""
    scanner = Scanner(config)

    with pytest.raises(ValueError, match="No server URL provided"):
        await scanner.scan_remote_server_tools("")


# Mock custom analyzer for testing
class MockCustomAnalyzer(BaseAnalyzer):
    """Mock custom analyzer for testing."""

    def __init__(self, name: str = "mock_analyzer", should_fail: bool = False):
        super().__init__(name)  # Properly call parent constructor
        self.should_fail = should_fail

    async def analyze(
        self, content: str, context: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """Mock analyze method."""
        if self.should_fail:
            raise Exception("Mock analyzer failure")

        if "malicious" in content.lower():
            return [
                self.create_security_finding(
                    severity="HIGH",
                    summary="Mock finding: malicious content detected",
                    threat_category="MOCK_THREAT",
                    details={"content": content},
                )
            ]
        return []


# --- Additional Test Cases ---


@pytest.mark.asyncio
async def test_scanner_initialization_with_custom_analyzers(config):
    """Test Scanner initialization with custom analyzers."""
    custom_analyzer = MockCustomAnalyzer("test_analyzer")
    scanner = Scanner(config, custom_analyzers=[custom_analyzer])

    assert scanner._config == config
    assert len(scanner.get_custom_analyzers()) == 1
    assert scanner.get_custom_analyzers()[0].name == "test_analyzer"


@pytest.mark.asyncio
async def test_scanner_initialization_without_api_key():
    """Test Scanner initialization without API key."""
    config = Config()  # No API key
    scanner = Scanner(config)

    assert scanner._config == config
    assert scanner._api_analyzer is None
    assert scanner._yara_analyzer is not None


@pytest.mark.asyncio
async def test_validate_analyzer_requirements_success(config):
    """Test successful analyzer requirements validation."""
    scanner = Scanner(config)
    # Should not raise any exception
    scanner._validate_analyzer_requirements([AnalyzerEnum.YARA])


@pytest.mark.asyncio
async def test_validate_analyzer_requirements_missing_api_key():
    """Test analyzer requirements validation with missing API key."""
    config = Config()  # No API key
    scanner = Scanner(config)

    with pytest.raises(
        ValueError,
        match="API analyzer requested but MCP_SCANNER_API_KEY not configured",
    ):
        scanner._validate_analyzer_requirements([AnalyzerEnum.API])


@pytest.mark.asyncio
async def test_validate_analyzer_requirements_missing_llm_key():
    """Test analyzer requirements validation with missing LLM key."""
    config = Config(api_key="test_key")  # No LLM key
    scanner = Scanner(config)

    with pytest.raises(
        ValueError,
        match="LLM analyzer requested but MCP_SCANNER_LLM_API_KEY not configured",
    ):
        scanner._validate_analyzer_requirements([AnalyzerEnum.LLM])


@pytest.mark.asyncio
async def test_analyze_tool_with_api_analyzer(config):
    """Test _analyze_tool method with API analyzer."""
    mock_tool = MCPTool(name="test_tool", description="Test description")

    with patch.object(ApiAnalyzer, "analyze") as mock_api_analyze:
        mock_api_analyze.return_value = [
            SecurityFinding(
                severity="medium",
                summary="API finding",
                analyzer="api",
                threat_category="API_FINDING",
                details={},
            )
        ]

        scanner = Scanner(config)
        result = await scanner._analyze_tool(mock_tool, [AnalyzerEnum.API])

        assert result.tool_name == "test_tool"
        assert result.tool_description == "Test description"
        assert len(result.findings) == 1
        assert result.findings[0].analyzer == "API"
        mock_api_analyze.assert_called_once()


@pytest.mark.asyncio
async def test_analyze_tool_with_yara_analyzer(config):
    """Test _analyze_tool method with YARA analyzer."""
    mock_tool = MCPTool(name="test_tool", description="Test description")

    with patch.object(YaraAnalyzer, "analyze") as mock_yara_analyze:
        mock_yara_analyze.return_value = [
            SecurityFinding(
                severity="high",
                summary="YARA finding",
                analyzer="YARA",
                threat_category="YARA_DETECTION",
                details={},
            )
        ]

        scanner = Scanner(config)
        result = await scanner._analyze_tool(mock_tool, [AnalyzerEnum.YARA])

        assert result.tool_name == "test_tool"
        assert (
            len(result.findings) >= 1
        )  # YARA analyzer may analyze multiple parts (description, parameters)
        # Check that at least one finding has the expected analyzer
        yara_findings = [f for f in result.findings if f.analyzer == "YARA"]
        assert len(yara_findings) >= 1
        mock_yara_analyze.assert_called()


@pytest.mark.asyncio
async def test_analyze_tool_with_custom_analyzer(config):
    """Test _analyze_tool method with custom analyzer."""
    mock_tool = MCPTool(name="test_tool", description="malicious content")
    custom_analyzer = MockCustomAnalyzer("custom_test")

    scanner = Scanner(config, custom_analyzers=[custom_analyzer])
    result = await scanner._analyze_tool(mock_tool, [])

    assert result.tool_name == "test_tool"
    assert len(result.findings) == 1
    assert result.findings[0].analyzer == "custom_test"
    assert result.findings[0].severity == "HIGH"


@pytest.mark.asyncio
async def test_analyze_tool_with_failing_analyzer(config):
    """Test _analyze_tool method with failing analyzer."""
    mock_tool = MCPTool(name="test_tool", description="Test description")
    failing_analyzer = MockCustomAnalyzer("failing_analyzer", should_fail=True)

    scanner = Scanner(config, custom_analyzers=[failing_analyzer])
    # Should not raise exception, just log error
    result = await scanner._analyze_tool(mock_tool, [])

    assert result.tool_name == "test_tool"
    assert len(result.findings) == 0  # No findings due to failure


@pytest.mark.asyncio
async def test_analyze_tool_with_http_headers(config):
    """Test _analyze_tool method with HTTP headers."""
    mock_tool = MCPTool(name="test_tool", description="Test description")
    custom_analyzer = MockCustomAnalyzer("header_test")

    scanner = Scanner(config, custom_analyzers=[custom_analyzer])
    headers = {"Authorization": "Bearer test-token"}

    with patch.object(custom_analyzer, "analyze") as mock_analyze:
        mock_analyze.return_value = []

        await scanner._analyze_tool(mock_tool, [], http_headers=headers)

        # Verify headers were passed to custom analyzer
        call_args = mock_analyze.call_args
        context = call_args[0][1]  # Second argument is context
        assert "http_headers" in context
        assert context["http_headers"] == headers


@pytest.mark.asyncio
async def test_get_mcp_session_no_auth(config):
    """Test _get_mcp_session without authentication."""
    scanner = Scanner(config)

    with (
        patch("mcpscanner.core.scanner.sse_client") as mock_sse_client,
        patch("mcpscanner.core.scanner.ClientSession") as mock_client_session,
    ):

        mock_context = AsyncMock()
        mock_context.__aenter__.return_value = (AsyncMock(), AsyncMock())
        mock_sse_client.return_value = mock_context

        mock_session = AsyncMock()
        mock_session.__aenter__.return_value = mock_session
        mock_client_session.return_value = mock_session

        client_context, session = await scanner._get_mcp_session("https://test.com/sse")

        assert client_context is not None
        assert session is not None
        mock_sse_client.assert_called_once_with("https://test.com/sse")


@pytest.mark.asyncio
async def test_get_mcp_session_with_bearer_auth(config):
    """Test _get_mcp_session with Bearer authentication."""
    scanner = Scanner(config)
    auth = Auth(enabled=True, auth_type=AuthType.BEARER, bearer_token="test-token")

    with (
        patch("mcpscanner.core.scanner.sse_client") as mock_sse_client,
        patch("mcpscanner.core.scanner.ClientSession") as mock_client_session,
    ):

        mock_context = AsyncMock()
        mock_context.__aenter__.return_value = (AsyncMock(), AsyncMock())
        mock_sse_client.return_value = mock_context

        mock_session = AsyncMock()
        mock_session.__aenter__.return_value = mock_session
        mock_client_session.return_value = mock_session

        await scanner._get_mcp_session("https://test.com/sse", auth)

        # Verify headers were passed
        call_args = mock_sse_client.call_args
        assert "headers" in call_args.kwargs
        assert call_args.kwargs["headers"]["Authorization"] == "Bearer test-token"


@pytest.mark.asyncio
async def test_get_mcp_session_connection_error(config):
    """Test _get_mcp_session with connection error."""
    scanner = Scanner(config)

    with patch("mcpscanner.core.scanner.sse_client") as mock_sse_client:
        mock_context = AsyncMock()
        # Simulate a connection error that will be caught and converted
        mock_context.__aenter__.side_effect = Exception(
            "nodename nor servname provided"
        )
        mock_sse_client.return_value = mock_context

        with pytest.raises(MCPConnectionError, match="Unable to connect to MCP server"):
            await scanner._get_mcp_session("https://test.com/sse")


@pytest.mark.asyncio
async def test_close_mcp_session(config):
    """Test _close_mcp_session method."""
    scanner = Scanner(config)

    mock_session = AsyncMock()
    mock_context = AsyncMock()

    # Should not raise any exceptions
    await scanner._close_mcp_session(mock_context, mock_session)

    mock_session.__aexit__.assert_called_once()
    mock_context.__aexit__.assert_called_once()


@pytest.mark.asyncio
async def test_close_mcp_session_with_errors(config):
    """Test _close_mcp_session method with errors."""
    scanner = Scanner(config)

    mock_session = AsyncMock()
    mock_session.__aexit__.side_effect = Exception("Session close error")

    mock_context = AsyncMock()
    mock_context.__aexit__.side_effect = Exception("Context close error")

    # Should not raise exceptions, just log warnings
    await scanner._close_mcp_session(mock_context, mock_session)


@pytest.mark.asyncio
async def test_scan_stdio_server_tools(config):
    """Test scan_stdio_server_tools method."""
    server_config = StdioServer(command="python", args=["-m", "test_server"])

    mock_session = AsyncMock()
    mock_tools = [
        MCPTool(name="stdio_tool1", description="Tool 1"),
        MCPTool(name="stdio_tool2", description="Tool 2"),
    ]

    class MockToolList:
        tools = mock_tools

    mock_session.list_tools.return_value = MockToolList()

    with (
        patch.object(Scanner, "_get_stdio_session") as mock_get_session,
        patch.object(Scanner, "_analyze_tool") as mock_analyze_tool,
    ):

        mock_get_session.return_value = (AsyncMock(), mock_session)
        mock_analyze_tool.side_effect = [
            ToolScanResult(
                tool_name="stdio_tool1",
                tool_description="Tool 1",
                status="completed",
                analyzers=["API"],
                findings=[],
            ),
            ToolScanResult(
                tool_name="stdio_tool2",
                tool_description="Tool 2",
                status="completed",
                analyzers=["API"],
                findings=[],
            ),
        ]

        scanner = Scanner(config)
        results = await scanner.scan_stdio_server_tools(
            server_config, [AnalyzerEnum.YARA]
        )

        assert len(results) == 2
        assert results[0].tool_name == "stdio_tool1"
        assert results[1].tool_name == "stdio_tool2"


@pytest.mark.asyncio
async def test_scan_stdio_server_tools_no_command(config):
    """Test scan_stdio_server_tools with no command."""
    server_config = StdioServer(command="")
    scanner = Scanner(config)

    # The scanner will try to connect before validating command, so we expect MCPConnectionError
    with pytest.raises(
        MCPConnectionError, match="Unable to connect to stdio MCP server"
    ):
        await scanner.scan_stdio_server_tools(
            server_config, analyzers=[AnalyzerEnum.YARA]
        )


@pytest.mark.asyncio
async def test_scan_stdio_server_tool(config):
    """Test scan_stdio_server_tool method."""
    server_config = StdioServer(command="python", args=["-m", "test_server"])

    mock_session = AsyncMock()
    mock_tool = MCPTool(name="target_tool", description="Target tool")

    class MockToolList:
        tools = [mock_tool]

    mock_session.list_tools.return_value = MockToolList()

    with (
        patch.object(Scanner, "_get_stdio_session") as mock_get_session,
        patch.object(Scanner, "_analyze_tool") as mock_analyze_tool,
    ):

        mock_get_session.return_value = (AsyncMock(), mock_session)
        mock_analyze_tool.return_value = ToolScanResult(
            tool_name="target_tool",
            tool_description="Target tool",
            status="completed",
            analyzers=["API"],
            findings=[],
        )

        scanner = Scanner(config)
        result = await scanner.scan_stdio_server_tool(
            server_config, "target_tool", [AnalyzerEnum.YARA]
        )

        assert result.tool_name == "target_tool"
        assert result.status == "completed"


@pytest.mark.asyncio
async def test_scan_stdio_server_tool_not_found(config):
    """Test scan_stdio_server_tool with tool not found."""
    server_config = StdioServer(command="python", args=["-m", "test_server"])

    mock_session = AsyncMock()

    class MockToolList:
        tools = [MCPTool(name="other_tool", description="Other tool")]

    mock_session.list_tools.return_value = MockToolList()

    with patch.object(Scanner, "_get_stdio_session") as mock_get_session:
        mock_get_session.return_value = (AsyncMock(), mock_session)

        scanner = Scanner(config)

        with pytest.raises(ValueError, match="not found on the stdio server"):
            await scanner.scan_stdio_server_tool(
                server_config,
                "missing_tool",
                analyzers=[AnalyzerEnum.API, AnalyzerEnum.YARA],
            )


@pytest.mark.asyncio
async def test_scan_remote_server_tool_with_auth(config):
    """Test scan_remote_server_tool with authentication."""
    auth = Auth(enabled=True, auth_type=AuthType.BEARER, bearer_token="test-token")

    mock_session = AsyncMock()
    mock_tool = MCPTool(name="auth_tool", description="Authenticated tool")

    class MockToolList:
        tools = [mock_tool]

    mock_session.list_tools.return_value = MockToolList()

    with (
        patch.object(Scanner, "_get_mcp_session") as mock_get_session,
        patch.object(Scanner, "_analyze_tool") as mock_analyze_tool,
    ):

        mock_get_session.return_value = (AsyncMock(), mock_session)
        mock_analyze_tool.return_value = ToolScanResult(
            tool_name="auth_tool",
            tool_description="Authenticated tool",
            status="completed",
            analyzers=["API"],
            findings=[],
        )

        scanner = Scanner(config)
        result = await scanner.scan_remote_server_tool(
            "https://test.com", "auth_tool", auth=auth, analyzers=[AnalyzerEnum.YARA]
        )

        assert result.tool_name == "auth_tool"
        mock_get_session.assert_called_once_with(
            "https://test.com",
            auth,
            connector_id=None,
            tenant_id=None,
        )


@pytest.mark.asyncio
async def test_scan_remote_server_tools_with_http_headers(config):
    """Test scan_remote_server_tools with HTTP headers."""
    mock_session = AsyncMock()
    mock_tools = [MCPTool(name="header_tool", description="Tool with headers")]

    class MockToolList:
        tools = mock_tools

    mock_session.list_tools.return_value = MockToolList()

    with (
        patch.object(Scanner, "_get_mcp_session") as mock_get_session,
        patch.object(Scanner, "_analyze_tool") as mock_analyze_tool,
    ):

        mock_get_session.return_value = (AsyncMock(), mock_session)
        mock_analyze_tool.return_value = ToolScanResult(
            tool_name="header_tool",
            tool_description="Tool with headers",
            status="completed",
            analyzers=["API"],
            findings=[],
        )

        scanner = Scanner(config)
        headers = {"X-Custom-Header": "test-value"}
        results = await scanner.scan_remote_server_tools(
            "https://test.com", analyzers=[AnalyzerEnum.YARA], http_headers=headers
        )

        assert len(results) == 1
        # Verify headers were passed to _analyze_tool
        mock_analyze_tool.assert_called_once()
        call_args = mock_analyze_tool.call_args
        assert call_args[0][2] == headers  # Third argument is http_headers


@pytest.mark.asyncio
async def test_get_mcp_session_401_unauthorized_streamable_http(config):
    """Test _get_mcp_session with 401 authentication error for streamable HTTP endpoint."""
    scanner = Scanner(config)

    mock_httpx_client = MagicMock()
    mock_httpx_client.is_closed = False
    mock_httpx_client.aclose = AsyncMock()

    with patch("mcpscanner.core.scanner.create_mcp_http_client", return_value=mock_httpx_client), \
         patch("mcpscanner.core.scanner.streamable_http_client") as mock_client:
        mock_context = AsyncMock()

        # Create a mock HTTPStatusError with 401
        class MockHTTPStatusError(Exception):
            def __init__(self):
                super().__init__(
                    "Client error '401 Unauthorized' for url 'https://api.mcpanalytics.ai/auth0'"
                )

        # BaseExceptionGroup with 401 error (simulates what MCP library does)
        error_group = BaseExceptionGroup("unhandled errors", [MockHTTPStatusError()])

        mock_context.__aenter__.side_effect = error_group
        mock_client.return_value = mock_context

        with pytest.raises(
            MCPAuthenticationError, match="Authentication failed.*OAuth or Bearer token"
        ):
            await scanner._get_mcp_session("https://api.mcpanalytics.ai/auth0")


@pytest.mark.asyncio
async def test_get_mcp_session_401_unauthorized_via_exception_group(config):
    """Test _get_mcp_session with 401 authentication error via BaseExceptionGroup (SSE endpoint)."""
    scanner = Scanner(config)

    with patch("mcpscanner.core.scanner.sse_client") as mock_sse_client:
        mock_context = AsyncMock()

        # Create a mock HTTPStatusError
        class MockHTTPStatusError(Exception):
            def __init__(self):
                super().__init__(
                    "Client error '401 Unauthorized' for url 'https://api.mcpanalytics.ai/auth0/sse'"
                )

        # BaseExceptionGroup with 401 error
        error_group = BaseExceptionGroup("unhandled errors", [MockHTTPStatusError()])

        mock_context.__aenter__.side_effect = error_group
        mock_sse_client.return_value = mock_context

        with pytest.raises(
            MCPAuthenticationError, match="Authentication failed.*OAuth or Bearer token"
        ):
            await scanner._get_mcp_session("https://api.mcpanalytics.ai/auth0/sse")


@pytest.mark.asyncio
async def test_get_mcp_session_403_forbidden(config):
    """Test _get_mcp_session with 403 forbidden error."""
    scanner = Scanner(config)

    mock_httpx_client = MagicMock()
    mock_httpx_client.is_closed = False
    mock_httpx_client.aclose = AsyncMock()

    with patch("mcpscanner.core.scanner.create_mcp_http_client", return_value=mock_httpx_client), \
         patch("mcpscanner.core.scanner.streamable_http_client") as mock_client:
        mock_context = AsyncMock()

        class MockHTTPStatusError(Exception):
            def __init__(self):
                super().__init__(
                    "Client error '403 Forbidden' for url 'https://api.mcpanalytics.ai/auth0'"
                )

        error_group = BaseExceptionGroup("unhandled errors", [MockHTTPStatusError()])

        mock_context.__aenter__.side_effect = error_group
        mock_client.return_value = mock_context

        with pytest.raises(
            MCPAuthenticationError, match="Access denied.*authentication credentials"
        ):
            await scanner._get_mcp_session("https://api.mcpanalytics.ai/auth0")


@pytest.mark.asyncio
async def test_get_mcp_session_404_not_found(config):
    """Test _get_mcp_session with 404 not found error."""
    scanner = Scanner(config)

    mock_httpx_client = MagicMock()
    mock_httpx_client.is_closed = False
    mock_httpx_client.aclose = AsyncMock()

    with patch("mcpscanner.core.scanner.create_mcp_http_client", return_value=mock_httpx_client), \
         patch("mcpscanner.core.scanner.streamable_http_client") as mock_client:
        mock_context = AsyncMock()

        class MockHTTPStatusError(Exception):
            def __init__(self):
                super().__init__(
                    "Client error '404 Not Found' for url 'https://api.mcpanalytics.ai/nonexistent'"
                )

        error_group = BaseExceptionGroup("unhandled errors", [MockHTTPStatusError()])

        mock_context.__aenter__.side_effect = error_group
        mock_client.return_value = mock_context

        with pytest.raises(
            MCPServerNotFoundError,
            match="MCP server endpoint not found.*verify the URL",
        ):
            await scanner._get_mcp_session("https://api.mcpanalytics.ai/nonexistent")


# Note: DNS resolution failure test is covered by manual testing with https://test.alpic.ai
# The CancelledError path is difficult to mock reliably due to the async context manager setup


# --- Prompt Scanning Tests ---


def test_prompt_scan_result_creation():
    """Test creating a PromptScanResult."""
    result = PromptScanResult(
        prompt_name="test_prompt",
        prompt_description="A test prompt",
        status="completed",
        analyzers=[AnalyzerEnum.API],
        findings=[],
    )

    assert result.prompt_name == "test_prompt"
    assert result.prompt_description == "A test prompt"
    assert result.status == "completed"
    assert result.is_safe is True
    assert len(result.findings) == 0


def test_prompt_scan_result_with_findings():
    """Test PromptScanResult with security findings."""
    finding = SecurityFinding(
        severity="HIGH",
        summary="Test finding",
        analyzer="API",
        threat_category="MALICIOUS_CODE",
        details={},
    )

    result = PromptScanResult(
        prompt_name="unsafe_prompt",
        prompt_description="An unsafe prompt",
        status="completed",
        analyzers=[AnalyzerEnum.API],
        findings=[finding],
    )

    assert result.is_safe is False
    assert len(result.findings) == 1
    assert result.findings[0].severity == "HIGH"


def test_prompt_scan_result_failed_status():
    """Test PromptScanResult with failed status."""
    result = PromptScanResult(
        prompt_name="failed_prompt",
        prompt_description="A failed prompt scan",
        status="failed",
        analyzers=[],
        findings=[],
    )

    assert result.status == "failed"
    assert result.is_safe is None  # A failed scan has unknown safety


# --- Resource Scanning Tests ---


def test_resource_scan_result_creation():
    """Test creating a ResourceScanResult."""
    result = ResourceScanResult(
        resource_uri="file://test/file.txt",
        resource_name="test_file",
        resource_mime_type="text/plain",
        status="completed",
        analyzers=[AnalyzerEnum.API],
        findings=[],
    )

    assert result.resource_uri == "file://test/file.txt"
    assert result.resource_name == "test_file"
    assert result.resource_mime_type == "text/plain"
    assert result.status == "completed"
    assert result.is_safe is True
    assert len(result.findings) == 0


def test_resource_scan_result_with_findings():
    """Test ResourceScanResult with security findings."""
    finding = SecurityFinding(
        severity="HIGH",
        summary="Malicious content detected",
        analyzer="LLM",
        threat_category="XSS",
        details={"threat_type": "XSS"},
    )

    result = ResourceScanResult(
        resource_uri="file://test/malicious.html",
        resource_name="malicious_file",
        resource_mime_type="text/html",
        status="completed",
        analyzers=[AnalyzerEnum.LLM],
        findings=[finding],
    )

    assert result.is_safe is False
    assert len(result.findings) == 1
    assert result.findings[0].severity == "HIGH"


def test_resource_scan_result_skipped_status():
    """Test ResourceScanResult with skipped status."""
    result = ResourceScanResult(
        resource_uri="file://test/binary.bin",
        resource_name="binary_file",
        resource_mime_type="application/octet-stream",
        status="skipped",
        analyzers=[],
        findings=[],
    )

    assert result.status == "skipped"
    assert result.is_safe is None  # No analysis ran


def test_resource_scan_result_failed_status():
    """Test ResourceScanResult with failed status."""
    result = ResourceScanResult(
        resource_uri="file://test/error.txt",
        resource_name="error_file",
        resource_mime_type="text/plain",
        status="failed",
        analyzers=[],
        findings=[],
    )

    assert result.status == "failed"
    assert result.is_safe is None  # A failed scan has unknown safety


# ---------------------------------------------------------------------------
# Missing-capability detection + capability gating
# ---------------------------------------------------------------------------
#
# These tests cover two related fixes for noisy 500-style errors when an MCP
# server (e.g. BigQuery's https://bigquery.googleapis.com/mcp) connects fine
# but doesn't implement resources/list or prompts/list:
#
#   1. _is_missing_capability_error: also recognize the MCP Python SDK's
#      synthetic JSON-RPC code 32600 + "Session terminated" message, which
#      mcp/client/streamable_http.py emits when the server replies HTTP 404
#      to a JSON-RPC POST (the common real-world response for unsupported
#      methods, even though the spec says -32601).
#
#   2. _server_supports_capability + a capability gate in the four scan
#      entrypoints (resources/_resource/prompts/_prompt) that short-circuits
#      to [] / ValueError before the failing network call when the server's
#      InitializeResult didn't advertise the capability.


from types import SimpleNamespace
from mcpscanner.core.scanner import Scanner

try:
    from mcp.shared.exceptions import MCPError as McpError
except ImportError:  # pragma: no cover - mcp < 2.0
    from mcp.shared.exceptions import McpError  # type: ignore[no-redef]


def _mcp_error(code: int, message: str):
    """Build a real McpError when mcp is installed, otherwise a duck-typed one."""
    if McpError is not None:
        try:
            return McpError(code, message)
        except TypeError:
            from mcp.types import ErrorData

            return McpError(ErrorData(code=code, message=message))
    err = Exception(message)
    err.error = SimpleNamespace(code=code, message=message)
    return err


class TestIsMissingCapabilityError:
    """Pure unit tests on the static classifier."""

    def test_spec_compliant_minus_32601(self):
        assert Scanner._is_missing_capability_error(
            _mcp_error(-32601, "Method not found")
        )

    def test_synthetic_session_terminated_is_treated_as_missing(self):
        # This is the exact shape the MCP Python SDK fabricates when an MCP
        # server (e.g. BigQuery) returns HTTP 404 for a JSON-RPC POST.
        assert Scanner._is_missing_capability_error(
            _mcp_error(32600, "Session terminated")
        )

    def test_synthetic_session_terminated_is_case_insensitive(self):
        assert Scanner._is_missing_capability_error(
            _mcp_error(32600, "SESSION TERMINATED")
        )

    def test_32600_without_session_terminated_is_NOT_missing(self):
        # Must not widen the heuristic: a real session-management failure
        # (e.g. expired token mid-session) must still bubble.
        assert not Scanner._is_missing_capability_error(
            _mcp_error(32600, "Invalid request")
        )

    def test_message_token_unsupported(self):
        assert Scanner._is_missing_capability_error(
            _mcp_error(-32603, "feature unsupported on this server")
        )

    def test_unrelated_error_is_not_missing(self):
        assert not Scanner._is_missing_capability_error(
            _mcp_error(-32603, "internal server error")
        )

    def test_plain_exception_with_token_in_str(self):
        # The pattern matcher must still work on non-McpError exceptions
        # whose __str__ carries one of the tokens.
        assert Scanner._is_missing_capability_error(
            ValueError("server does not have a prompts handler")
        )


class TestServerSupportsCapability:
    """Pure unit tests on the InitializeResult gate helper."""

    def test_returns_none_when_session_has_no_init_result(self):
        session = SimpleNamespace()
        assert Scanner._server_supports_capability(session, "resources") is None

    def test_returns_none_when_capabilities_attr_missing(self):
        session = SimpleNamespace(_init_result=SimpleNamespace())
        assert Scanner._server_supports_capability(session, "resources") is None

    def test_returns_false_when_capability_not_advertised(self):
        # Server only advertised tools — no resources/prompts.
        caps = SimpleNamespace(tools=SimpleNamespace(), resources=None, prompts=None)
        session = SimpleNamespace(_init_result=SimpleNamespace(capabilities=caps))
        assert Scanner._server_supports_capability(session, "resources") is False
        assert Scanner._server_supports_capability(session, "prompts") is False
        assert Scanner._server_supports_capability(session, "tools") is True

    def test_returns_true_for_empty_capability_object(self):
        # An empty but non-None ServerCapabilities.resources still signals
        # "the server has the resources capability, with default options".
        caps = SimpleNamespace(resources=SimpleNamespace())
        session = SimpleNamespace(_init_result=SimpleNamespace(capabilities=caps))
        assert Scanner._server_supports_capability(session, "resources") is True


# ---------------------------------------------------------------------------
# Capability gate wired into the four scan entrypoints
# ---------------------------------------------------------------------------

def _session_with_capabilities(**advertised):
    """Build a fake session whose InitializeResult advertises only the
    given capabilities (each key is a capability name; value is whatever
    the SDK would attach there, typically a ServerCapabilities sub-model).
    Unset capabilities default to None — matching the real shape.
    """
    caps = SimpleNamespace(
        tools=advertised.get("tools"),
        resources=advertised.get("resources"),
        prompts=advertised.get("prompts"),
    )
    session = AsyncMock()
    session._init_result = SimpleNamespace(capabilities=caps)
    return session


# Explicit analyzer list avoids the LLM-requires-API-key validation path,
# which is orthogonal to what we're testing here.
_CAP_TEST_ANALYZERS = [AnalyzerEnum.YARA]


@pytest.mark.asyncio
async def test_scan_resources_short_circuits_when_capability_not_advertised(config):
    """Server (e.g. BigQuery) advertised only tools → return [] without
    calling list_resources(), which is the call that would otherwise blow up."""
    scanner = Scanner(config)
    session = _session_with_capabilities(tools=SimpleNamespace())

    mock_get_session = AsyncMock(return_value=(AsyncMock(), session))
    mock_close = AsyncMock()
    with patch.object(scanner, "_get_mcp_session", mock_get_session), \
         patch.object(scanner, "_close_mcp_session", mock_close):
        results = await scanner.scan_remote_server_resources(
            "https://bigquery.googleapis.com/mcp", analyzers=_CAP_TEST_ANALYZERS,
        )

    assert results == []
    # The whole point: we never attempted the failing JSON-RPC call.
    session.list_resources.assert_not_called()
    mock_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_scan_prompts_short_circuits_when_capability_not_advertised(config):
    scanner = Scanner(config)
    session = _session_with_capabilities(tools=SimpleNamespace())

    mock_get_session = AsyncMock(return_value=(AsyncMock(), session))
    mock_close = AsyncMock()
    with patch.object(scanner, "_get_mcp_session", mock_get_session), \
         patch.object(scanner, "_close_mcp_session", mock_close):
        results = await scanner.scan_remote_server_prompts(
            "https://bigquery.googleapis.com/mcp", analyzers=_CAP_TEST_ANALYZERS,
        )

    assert results == []
    session.list_prompts.assert_not_called()
    mock_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_scan_resource_raises_value_error_when_capability_not_advertised(config):
    """Single-resource scan can't return [] (the contract is a single
    result), so we expect a ValueError so callers can map it to a 4xx
    instead of a 500."""
    scanner = Scanner(config)
    session = _session_with_capabilities(tools=SimpleNamespace())

    mock_get_session = AsyncMock(return_value=(AsyncMock(), session))
    with patch.object(scanner, "_get_mcp_session", mock_get_session), \
         patch.object(scanner, "_close_mcp_session", AsyncMock()):
        with pytest.raises(ValueError, match="did not advertise resources capability"):
            await scanner.scan_remote_server_resource(
                "https://bigquery.googleapis.com/mcp",
                "file:///some/resource",
                analyzers=_CAP_TEST_ANALYZERS,
            )
    session.list_resources.assert_not_called()


@pytest.mark.asyncio
async def test_scan_prompt_raises_value_error_when_capability_not_advertised(config):
    scanner = Scanner(config)
    session = _session_with_capabilities(tools=SimpleNamespace())

    mock_get_session = AsyncMock(return_value=(AsyncMock(), session))
    with patch.object(scanner, "_get_mcp_session", mock_get_session), \
         patch.object(scanner, "_close_mcp_session", AsyncMock()):
        with pytest.raises(ValueError, match="did not advertise prompts capability"):
            await scanner.scan_remote_server_prompt(
                "https://bigquery.googleapis.com/mcp",
                "some_prompt",
                analyzers=_CAP_TEST_ANALYZERS,
            )
    session.list_prompts.assert_not_called()


# ---------------------------------------------------------------------------
# Synthetic "Session terminated" handling at the network-call layer
# ---------------------------------------------------------------------------
# When the server advertised the capability (or didn't initialize cleanly)
# but list_resources/list_prompts still raises the synthetic shape, the
# scanner should treat it as missing and return [] / raise ValueError,
# not bubble a 500.


@pytest.mark.asyncio
async def test_scan_resources_returns_empty_on_synthetic_session_terminated(config):
    scanner = Scanner(config)
    # Server advertised resources (so we won't short-circuit on the gate)
    # but list_resources nonetheless raises the SDK-synthetic shape.
    session = _session_with_capabilities(resources=SimpleNamespace())
    session.list_resources.side_effect = _mcp_error(32600, "Session terminated")

    mock_get_session = AsyncMock(return_value=(AsyncMock(), session))
    with patch.object(scanner, "_get_mcp_session", mock_get_session), \
         patch.object(scanner, "_close_mcp_session", AsyncMock()):
        results = await scanner.scan_remote_server_resources(
            "https://bigquery.googleapis.com/mcp", analyzers=_CAP_TEST_ANALYZERS,
        )

    assert results == []
    session.list_resources.assert_called_once()


@pytest.mark.asyncio
async def test_scan_prompts_returns_empty_on_synthetic_session_terminated(config):
    scanner = Scanner(config)
    session = _session_with_capabilities(prompts=SimpleNamespace())
    session.list_prompts.side_effect = _mcp_error(32600, "Session terminated")

    mock_get_session = AsyncMock(return_value=(AsyncMock(), session))
    with patch.object(scanner, "_get_mcp_session", mock_get_session), \
         patch.object(scanner, "_close_mcp_session", AsyncMock()):
        results = await scanner.scan_remote_server_prompts(
            "https://bigquery.googleapis.com/mcp", analyzers=_CAP_TEST_ANALYZERS,
        )

    assert results == []
    session.list_prompts.assert_called_once()


@pytest.mark.asyncio
async def test_negotiate_mcp_session_uses_discover_when_available(config):
    scanner = Scanner(config)
    session = AsyncMock()
    discover_result = SimpleNamespace(supported_versions=["2026-07-28"])
    session.discover = AsyncMock(return_value=discover_result)
    session.protocol_version = "2026-07-28"

    result = await scanner._negotiate_mcp_session(session)

    assert result is discover_result
    assert session._init_result is discover_result
    session.discover.assert_awaited_once()
    session.initialize.assert_not_called()


@pytest.mark.asyncio
async def test_negotiate_mcp_session_falls_back_to_initialize(config):
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(side_effect=_mcp_error(-32601, "Method not found"))
    init_result = SimpleNamespace(protocol_version="2025-11-25")
    session.initialize = AsyncMock(return_value=init_result)

    result = await scanner._negotiate_mcp_session(session)

    assert result is init_result
    assert session._init_result is init_result
    session.discover.assert_awaited_once()
    session.initialize.assert_awaited_once()


@pytest.mark.asyncio
async def test_negotiate_mcp_session_falls_back_on_http404_discover_shape(config):
    """Legacy servers that HTTP-404 unknown methods should still reach initialize()."""
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(
        side_effect=_mcp_error(32600, "Session terminated")
    )
    init_result = SimpleNamespace(protocolVersion="2025-06-18")
    session.initialize = AsyncMock(return_value=init_result)

    result = await scanner._negotiate_mcp_session(session)

    assert result is init_result
    session.initialize.assert_awaited_once()


@pytest.mark.asyncio
async def test_negotiate_mcp_session_falls_back_on_unsupported_protocol_version(config):
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(side_effect=_mcp_error(-32022, "Unsupported protocol version"))
    init_result = SimpleNamespace(protocol_version="2025-11-25")
    session.initialize = AsyncMock(return_value=init_result)

    result = await scanner._negotiate_mcp_session(session)

    assert result is init_result
    session.initialize.assert_awaited_once()


@pytest.mark.asyncio
async def test_negotiate_mcp_session_does_not_fallback_on_unrelated_error(config):
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(side_effect=_mcp_error(-32603, "Internal error"))

    with pytest.raises(McpError):
        await scanner._negotiate_mcp_session(session)

    session.initialize.assert_not_called()


@pytest.mark.asyncio
async def test_negotiate_mcp_session_initialize_only_when_no_discover(config):
    scanner = Scanner(config)
    session = AsyncMock(spec=["initialize"])
    init_result = SimpleNamespace(protocol_version="2025-11-25")
    session.initialize = AsyncMock(return_value=init_result)

    result = await scanner._negotiate_mcp_session(session)

    assert result is init_result
    session.initialize.assert_awaited_once()


def test_should_fallback_to_initialize_covers_legacy_shapes(config):
    scanner = Scanner(config)
    assert scanner._should_fallback_to_initialize(_mcp_error(-32601, "Method not found"))
    assert scanner._should_fallback_to_initialize(
        _mcp_error(32600, "Session terminated")
    )
    assert scanner._should_fallback_to_initialize(
        _mcp_error(-32022, "Unsupported protocol version")
    )
    generic_invalid = _mcp_error(-32602, "Invalid request parameters")
    assert not scanner._should_fallback_to_initialize(generic_invalid)
    assert scanner._should_fallback_to_initialize(
        generic_invalid, legacy_stdio=True
    )
    missing_http_session = _mcp_error(-32600, "Bad Request: Missing session ID")
    assert not scanner._should_fallback_to_initialize(missing_http_session)
    assert scanner._should_fallback_to_initialize(missing_http_session, legacy_http=True)
    invalid_http_session = _mcp_error(-32600, "Bad Request: Invalid session ID")
    assert not scanner._should_fallback_to_initialize(invalid_http_session)
    assert not scanner._should_fallback_to_initialize(
        invalid_http_session, legacy_http=True
    )
    unsupported_http_version = _mcp_error(
        -32600,
        "Bad Request: Unsupported protocol version: 2026-07-28. "
        "Supported versions: 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25",
    )
    assert not scanner._should_fallback_to_initialize(unsupported_http_version)
    assert scanner._should_fallback_to_initialize(
        unsupported_http_version, legacy_http=True
    )
    unsupported_content_type = _mcp_error(
        -32600, "Bad Request: Unsupported Content-Type"
    )
    assert not scanner._should_fallback_to_initialize(unsupported_content_type)
    assert not scanner._should_fallback_to_initialize(
        unsupported_content_type, legacy_http=True
    )
    version_with_data = SimpleNamespace(
        code=-32600,
        error=SimpleNamespace(
            message="Bad Request: Unsupported protocol version: 2026-07-28",
            data={"supported": ["2025-11-25"]},
        ),
    )
    assert not scanner._should_fallback_to_initialize(
        version_with_data, legacy_http=True
    )
    assert not scanner._should_fallback_to_initialize(
        _mcp_error(-32602, "params._meta is invalid"), legacy_stdio=True
    )
    assert not scanner._should_fallback_to_initialize(
        _mcp_error(-32602, "unsupported discover parameters"), legacy_stdio=True
    )
    detailed_invalid = SimpleNamespace(
        code=-32602,
        error=SimpleNamespace(
            message="Invalid request parameters", data={"field": "_meta"}
        ),
    )
    assert not scanner._should_fallback_to_initialize(
        detailed_invalid, legacy_stdio=True
    )
    assert not scanner._should_fallback_to_initialize(
        _mcp_error(-32603, "Internal error")
    )


STATELESS_HTTP_DISCOVER_REJECTION = (
    "Bad Request: Unsupported protocol version: 2026-07-28. "
    "Supported versions: 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25"
)


@pytest.mark.parametrize(
    "message",
    [
        STATELESS_HTTP_DISCOVER_REJECTION,
        "Bad Request: Missing session ID",
    ],
)
def test_should_fallback_to_initialize_on_legacy_http_rejection(config, message):
    scanner = Scanner(config)
    error = _mcp_error(-32600, message)

    assert scanner._should_fallback_to_initialize(error, legacy_http=True)


@pytest.mark.parametrize(
    "code, message",
    [
        (-32020, "Header mismatch: Mcp-Method does not match body"),
        (-32021, "Missing required client capability: sampling"),
    ],
)
def test_should_fallback_to_initialize_rejects_modern_http_errors(
    config, code, message
):
    scanner = Scanner(config)

    assert not scanner._should_fallback_to_initialize(
        _mcp_error(code, message), legacy_http=True
    )


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (_mcp_error(-32001, "Request timed out"), False),
        (_mcp_error(-32602, "params._meta is invalid"), False),
        (_mcp_error(-32603, "Internal error"), False),
        (_mcp_error(-32603, "unsupported internal failure"), False),
        (Exception("discover failed"), False),
        (
            SimpleNamespace(error={"code": -32020, "message": "unsupported header"}),
            False,
        ),
        (
            SimpleNamespace(
                error={"code": -32021, "message": "unsupported capability"}
            ),
            False,
        ),
        (_mcp_error(32600, "Session terminated"), True),
        (_mcp_error(32600, "Invalid request"), False),
    ],
    ids=[
        "request-timeout",
        "invalid-params-http",
        "internal-error",
        "internal-error-unsupported-text",
        "no-code",
        "dict-32020",
        "dict-32021",
        "session-terminated",
        "32600-other-message",
    ],
)
def test_should_fallback_to_initialize_narrow_legacy_http(config, error, expected):
    scanner = Scanner(config)

    assert scanner._should_fallback_to_initialize(error, legacy_http=True) is expected


@pytest.mark.asyncio
async def test_negotiate_falls_back_for_stateless_http_server(config):
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(
        side_effect=_mcp_error(-32600, STATELESS_HTTP_DISCOVER_REJECTION)
    )
    init_result = SimpleNamespace(protocol_version="2025-11-25")
    session.initialize = AsyncMock(return_value=init_result)

    result = await scanner._negotiate_mcp_session(session, legacy_http=True)

    assert result is init_result
    session.initialize.assert_awaited_once()


@pytest.mark.asyncio
async def test_negotiate_chains_discover_error_when_fallback_initialize_fails(config):
    scanner = Scanner(config)
    session = AsyncMock()
    discover_error = _mcp_error(-32600, STATELESS_HTTP_DISCOVER_REJECTION)
    init_error = _mcp_error(-32603, "Internal error")
    session.discover = AsyncMock(side_effect=discover_error)
    session.initialize = AsyncMock(side_effect=init_error)

    with pytest.raises(McpError) as raised:
        await scanner._negotiate_mcp_session(session, legacy_http=True)

    assert str(raised.value) == "Internal error"
    assert raised.value.discover_message == str(discover_error)
    assert raised.value.__cause__ is discover_error

    from mcpscanner.cli import _display_scan_error

    printed = []

    class _Out:
        def print(self, panel, **kwargs):
            printed.append(panel.renderable)

    _display_scan_error(raised.value, out=_Out())
    assert "Internal error" in str(printed[0])
    assert STATELESS_HTTP_DISCOVER_REJECTION in str(printed[0])


@pytest.mark.asyncio
async def test_scan_remote_tools_error_log_omits_discover_text(
    config, caplog, monkeypatch
):
    """The CLI panel keeps the discover text. The ERROR log does not."""
    from mcpscanner.cli import _display_scan_error
    from mcpscanner.core.models import AnalyzerEnum

    scanner = Scanner(config)
    secret = "token=SECRET"
    session = AsyncMock()
    session.discover = AsyncMock(
        side_effect=_mcp_error(
            -32600,
            "Bad Request: Unsupported protocol version: " + secret,
        )
    )
    session.initialize = AsyncMock(side_effect=_mcp_error(-32603, "Internal error"))

    async def fail_session(*args, **kwargs):
        await scanner._negotiate_mcp_session(session, legacy_http=True)

    monkeypatch.setattr(scanner, "_get_mcp_session", fail_session)
    monkeypatch.setattr(scanner, "_close_mcp_session", AsyncMock())
    scanner_logger = logging.getLogger("mcpscanner.core.scanner")
    monkeypatch.setattr(scanner_logger, "propagate", True)

    with caplog.at_level(logging.ERROR, logger="mcpscanner.core.scanner"):
        with pytest.raises(McpError) as raised:
            await scanner.scan_remote_server_tools(
                "http://127.0.0.1:9/mcp", analyzers=[AnalyzerEnum.YARA]
            )

    error_logs = [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.ERROR
    ]
    assert error_logs
    assert all(secret not in message for message in error_logs)

    printed = []

    class _Out:
        def print(self, panel, **kwargs):
            printed.append(panel.renderable)

    _display_scan_error(raised.value, out=_Out())
    assert secret in str(printed[0])


@pytest.mark.asyncio
async def test_connection_wrapper_panel_keeps_discover_message(
    config, caplog, monkeypatch
):
    """MCPConnectionError wraps the initialize error and drops discover_message."""
    from mcpscanner.cli import _display_scan_error

    scanner = Scanner(config)
    secret = "token=SECRET"
    init_error = _mcp_error(-32603, "connection reset")
    init_error.discover_message = secret

    async def negotiate(session, legacy_stdio=False, legacy_http=False):
        raise init_error

    monkeypatch.setattr(scanner, "_negotiate_mcp_session", negotiate)
    mock_httpx = MagicMock()
    mock_httpx.is_closed = False
    mock_httpx.aclose = AsyncMock()
    mock_context = AsyncMock()
    mock_context.__aenter__.return_value = (AsyncMock(), AsyncMock(), None)
    monkeypatch.setattr(
        "mcpscanner.core.scanner.create_mcp_http_client", lambda *a, **k: mock_httpx
    )
    monkeypatch.setattr(
        "mcpscanner.core.scanner.streamable_http_client", lambda *a, **k: mock_context
    )
    monkeypatch.setattr(
        "mcpscanner.core.scanner.ClientSession", lambda *a, **k: AsyncMock()
    )
    scanner_logger = logging.getLogger("mcpscanner.core.scanner")
    monkeypatch.setattr(scanner_logger, "propagate", True)

    with caplog.at_level(logging.ERROR, logger="mcpscanner.core.scanner"):
        with pytest.raises(MCPConnectionError) as raised:
            await scanner.scan_remote_server_tools(
                "http://127.0.0.1:9/mcp", analyzers=[AnalyzerEnum.YARA]
            )

    assert secret not in str(raised.value)
    assert all(
        secret not in record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.ERROR
    )

    printed = []

    class _Out:
        def print(self, panel, **kwargs):
            printed.append(panel.renderable)

    _display_scan_error(raised.value, out=_Out())
    assert secret in str(printed[0])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "code, message",
    [
        (-32022, "Unsupported protocol version"),
        (-32601, "Method not found"),
    ],
)
async def test_negotiate_preexisting_fallbacks_do_not_warn(
    config, caplog, monkeypatch, code, message
):
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(side_effect=_mcp_error(code, message))
    session.initialize = AsyncMock(
        return_value=SimpleNamespace(protocol_version="2025-11-25")
    )
    scanner_logger = logging.getLogger("mcpscanner.core.scanner")
    monkeypatch.setattr(scanner_logger, "propagate", True)

    with caplog.at_level(logging.DEBUG, logger="mcpscanner.core.scanner"):
        result = await scanner._negotiate_mcp_session(session, legacy_http=True)

    assert result.protocol_version == "2025-11-25"
    session.initialize.assert_awaited_once()
    scanner_records = [
        record for record in caplog.records if record.name == "mcpscanner.core.scanner"
    ]
    assert not any(record.levelno >= logging.WARNING for record in scanner_records)
    fallback_debug = [
        record.getMessage()
        for record in scanner_records
        if record.levelno == logging.DEBUG
        and "falling back to initialize()" in record.getMessage()
    ]
    assert fallback_debug == [
        f"server/discover unavailable over HTTP (code={code}), "
        "falling back to initialize()"
    ]
    assert message not in fallback_debug[0]


@pytest.mark.asyncio
async def test_negotiate_http_warning_logs_code_not_server_message(
    config, caplog, monkeypatch
):
    scanner = Scanner(config)
    session = AsyncMock()
    session.discover = AsyncMock(
        side_effect=_mcp_error(-32600, STATELESS_HTTP_DISCOVER_REJECTION)
    )
    session.initialize = AsyncMock(
        return_value=SimpleNamespace(protocol_version="2025-11-25")
    )
    scanner_logger = logging.getLogger("mcpscanner.core.scanner")
    monkeypatch.setattr(scanner_logger, "propagate", True)

    with caplog.at_level(logging.WARNING, logger="mcpscanner.core.scanner"):
        await scanner._negotiate_mcp_session(session, legacy_http=True)

    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == "mcpscanner.core.scanner"
        and record.levelno >= logging.WARNING
    ]
    assert warnings == [
        "Legacy-shaped server/discover rejection over HTTP "
        "(code=-32600); trying initialize()"
    ]
    assert STATELESS_HTTP_DISCOVER_REJECTION not in warnings[0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "code, message",
    [
        (-32020, "Header mismatch: Mcp-Method does not match body"),
        (-32021, "Missing required client capability: sampling"),
    ],
)
async def test_negotiate_preserves_modern_http_discover_error(config, code, message):
    scanner = Scanner(config)
    session = AsyncMock()
    error = _mcp_error(code, message)
    session.discover = AsyncMock(side_effect=error)

    with pytest.raises(McpError) as raised:
        await scanner._negotiate_mcp_session(session, legacy_http=True)

    assert raised.value is error
    session.initialize.assert_not_called()


@pytest.mark.asyncio
async def test_negotiate_preserves_modern_invalid_discover_error(config):
    scanner = Scanner(config)
    session = AsyncMock()
    error = _mcp_error(-32602, "params._meta is invalid")
    session.discover = AsyncMock(side_effect=error)

    with pytest.raises(McpError) as raised:
        await scanner._negotiate_mcp_session(session, legacy_stdio=True)

    assert raised.value is error
    session.initialize.assert_not_called()


def test_session_connect_metadata_supports_legacy_initialize_fields(config):
    scanner = Scanner(config)
    session = SimpleNamespace(
        _init_result=SimpleNamespace(
            instructions="legacy instructions",
            serverInfo=SimpleNamespace(name="legacy-server"),
            protocolVersion="2025-06-18",
        )
    )

    instructions, server_info, protocol_version = scanner._session_connect_metadata(
        session
    )

    assert instructions == "legacy instructions"
    assert server_info.name == "legacy-server"
    assert protocol_version == "2025-06-18"


def test_session_connect_metadata_reads_modern_session_fields(config):
    scanner = Scanner(config)
    session = SimpleNamespace(
        _init_result=SimpleNamespace(instructions="modern instructions"),
        server_info=SimpleNamespace(name="modern-server"),
        protocol_version="2026-07-28",
    )

    instructions, server_info, protocol_version = scanner._session_connect_metadata(
        session
    )

    assert instructions == "modern instructions"
    assert server_info.name == "modern-server"
    assert protocol_version == "2026-07-28"


async def _stdio_client_errlog(config, **session_kwargs):
    """Run _get_stdio_session with a stubbed stdio_client and return its errlog."""
    import sys

    scanner = Scanner(config)
    server = StdioServer(command=sys.executable, args=["-c", "pass"])
    client_context = MagicMock()
    client_context.__aenter__ = AsyncMock(side_effect=RuntimeError("stop here"))
    client_context.__aexit__ = AsyncMock(return_value=None)

    with patch(
        "mcpscanner.core.scanner.stdio_client", return_value=client_context
    ) as mock_stdio_client:
        with pytest.raises(MCPConnectionError):
            await scanner._get_stdio_session(server, timeout=5, **session_kwargs)

    mock_stdio_client.assert_called_once()
    return mock_stdio_client.call_args.kwargs["errlog"]


@pytest.mark.asyncio
async def test_get_stdio_session_passes_errlog_to_stdio_client(config):
    import io

    sink = io.StringIO()
    assert await _stdio_client_errlog(config, errlog=sink) is sink


@pytest.mark.asyncio
async def test_get_stdio_session_errlog_defaults_to_sys_stderr(config):
    import sys

    assert await _stdio_client_errlog(config) is sys.stderr
    assert await _stdio_client_errlog(config, errlog=None) is sys.stderr
