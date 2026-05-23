import pytest
import tempfile
import shutil
from pathlib import Path
from src.agent.sandbox import AgentSandbox, ResourceLimits

class TestAgentSandbox:
    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()
        self.sandbox = AgentSandbox(base_path=self.temp_dir)

    def teardown_method(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_create_valid_sandbox(self):
        agent_id = "agent_123"
        path = self.sandbox.create(agent_id)
        assert path.exists()
        assert path.parent.resolve() == Path(self.temp_dir).resolve()
        assert self.sandbox.get_path(agent_id) == path

    def test_create_invalid_empty_id(self):
        with pytest.raises(ValueError, match="cannot be empty"):
            self.sandbox.create("")

    def test_create_invalid_separators(self):
        with pytest.raises(ValueError, match="cannot contain path separators"):
            self.sandbox.create("agent/1")
            
        with pytest.raises(ValueError, match="cannot contain path separators"):
            self.sandbox.create("agent\\1")

    def test_create_invalid_traversal(self):
        with pytest.raises(ValueError):
            self.sandbox.create("../outside")

    def test_create_invalid_resolve_to_base(self):
        with pytest.raises(ValueError):
            self.sandbox.create(".")

    def test_destroy_sandbox(self):
        agent_id = "agent_456"
        path = self.sandbox.create(agent_id)
        assert path.exists()
        assert self.sandbox.destroy(agent_id)
        assert not path.exists()
        assert self.sandbox.get_path(agent_id) is None
