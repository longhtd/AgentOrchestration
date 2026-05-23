import pytest
from src.agent.registry import AgentRegistry, AgentStatus
from src.agent.executor import AgentExecutor
from src.common.metrics import metrics

class TestRegistrySecurity:
    def setup_method(self):
        self.registry = AgentRegistry()
        self.executor = AgentExecutor()
        metrics._counters.clear()  # reset metrics

    def test_register_path_traversal_name(self):
        with pytest.raises(ValueError, match="Path traversal detected in name"):
            self.registry.register("../malicious", "worker.processor")
        assert metrics._counters["registry.path_traversal_blocked"] == 1

    def test_register_path_traversal_type(self):
        with pytest.raises(ValueError, match="Path traversal detected in agent_type"):
            self.registry.register("valid-name", "worker/../malicious")
        assert metrics._counters["registry.path_traversal_blocked"] == 1

    def test_get_path_traversal_id(self):
        with pytest.raises(ValueError, match="Path traversal detected in agent_id"):
            self.registry.get("../malicious-id")
        assert metrics._counters["registry.path_traversal_blocked"] == 1

    def test_update_status_path_traversal_id(self):
        with pytest.raises(ValueError, match="Path traversal detected in agent_id"):
            self.registry.update_status("../malicious-id", AgentStatus.RUNNING)
        assert metrics._counters["registry.path_traversal_blocked"] == 1

    def test_delete_path_traversal_id(self):
        with pytest.raises(ValueError, match="Path traversal detected in agent_id"):
            self.registry.delete("../malicious-id")
        assert metrics._counters["registry.path_traversal_blocked"] == 1

    def test_build_artifact_path_traversal(self):
        agent_id = self.registry.register("valid-agent", "worker.processor")
        
        # Test path traversal in agent_id
        with pytest.raises(ValueError, match="Path traversal detected in agent_id"):
            self.registry.build_artifact_path("../malicious-id", "metadata.json")
        
        # Test path traversal in filename
        with pytest.raises(ValueError, match="Path traversal detected in filename"):
            self.registry.build_artifact_path(agent_id, "../../outside.json")
            
        assert metrics._counters["registry.path_traversal_blocked"] == 2

    def test_build_artifact_path_valid(self):
        agent_id = self.registry.register("valid-agent", "worker.processor")
        path = self.registry.build_artifact_path(agent_id, "metadata.json")
        assert path == f"artifacts/worker.processor/{agent_id}/metadata.json"

    def test_cache_and_invalidation(self):
        agent_id = self.registry.register("test-agent", "worker.processor")
        
        # Resolve to populate cache
        agent = self.registry.get(agent_id)
        assert agent_id in self.registry._cache
        assert self.registry._cache[agent_id]["status"] == "pending"
        
        # Update status - should invalidate cache
        assert self.registry.update_status(agent_id, AgentStatus.RUNNING)
        assert agent_id not in self.registry._cache
        
        # Resolve again to populate cache
        agent2 = self.registry.get(agent_id)
        assert agent2["status"] == "running"
        assert agent_id in self.registry._cache
        
        # Delete agent - should invalidate cache
        assert self.registry.delete(agent_id)
        assert agent_id not in self.registry._cache

    @pytest.mark.anyio
    async def test_executor_handler_path_traversal(self):
        # Define a mock handler with a malicious name
        class MaliciousHandler:
            pass
        
        handler = MaliciousHandler()
        handler.__name__ = "../../malicious_handler"
        
        with pytest.raises(ValueError, match="Invalid handler name"):
            await self.executor.execute("agent-123", {"id": "task-1"}, handler)
            
        assert metrics._counters["registry.path_traversal_blocked"] == 1
