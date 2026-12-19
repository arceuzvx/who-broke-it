"""P0-06: Model registry enforcement.

This test ensures every LLM agent has an explicit model configuration.
It fails the build if any agent lacks a corresponding ADAPTION_MODEL_* env var.
"""

import os
import re
from pathlib import Path


class TestModelRegistryEnforcement:
    """Test that all agents have explicit model configuration."""

    def test_all_agents_have_model_config(self):
        """Every LLM agent must have a corresponding ADAPTION_MODEL_* env var."""
        # Find all agent files
        agents_dir = (
            Path(__file__).parent.parent / "src" / "who_broke_it_backend" / "agents"
        )
        agent_files = list(agents_dir.glob("*_agent.py"))

        # Extract agent role names from filenames
        # e.g., "behavioural_agent.py" -> "behavioural"
        agent_roles = []
        for f in agent_files:
            # Skip base classes, schemas, and test spikes
            # Also skip code-only agents (verifier) and test utilities (fake_model)
            if f.name in (
                "base.py",
                "schemas.py",
                "spike_schemas.py",
                "model_factory.py",
                "orchestrator_agent.py",
                "spike_agent.py",
                "verifier_agent.py",  # Verifier is code-only, no LLM
                "fake_model.py",
            ):
                continue
            match = re.match(r"(\w+)_agent\.py", f.name)
            if match:
                agent_roles.append(match.group(1))

        # Check that each agent role has a corresponding env var
        missing_configs = []
        for role in agent_roles:
            env_var = f"ADAPTION_MODEL_{role.upper()}"
            if env_var not in os.environ:
                # Check if it's defined in config.py with a default
                config_path = agents_dir.parent / "config.py"
                config_content = config_path.read_text()
                attr_name = f"adaption_model_{role}"
                if attr_name not in config_content:
                    missing_configs.append((role, env_var))

        assert not missing_configs, (
            f"Missing model configuration for {len(missing_configs)} agent(s):\n"
            + "\n".join(
                f"  - {role}: requires {env_var} or adaption_model_{role} in config.py"
                for role, env_var in missing_configs
            )
            + "\n\nSee models/REGISTRY.md for configuration requirements."
        )

    def test_registry_file_exists(self):
        """models/REGISTRY.md must exist documenting all models."""
        registry_path = Path(__file__).parent.parent / "models" / "REGISTRY.md"
        assert registry_path.exists(), "models/REGISTRY.md is required"

    def test_registry_documents_all_roles(self):
        """REGISTRY.md must document all agent roles."""
        # Read registry
        registry_path = Path(__file__).parent.parent / "models" / "REGISTRY.md"
        registry_content = registry_path.read_text()

        # Find all agent files
        agents_dir = (
            Path(__file__).parent.parent / "src" / "who_broke_it_backend" / "agents"
        )
        agent_files = list(agents_dir.glob("*_agent.py"))

        # Extract roles (exclude code-only agents like verifier)
        agent_roles = []
        for f in agent_files:
            if f.name in (
                "base.py",
                "schemas.py",
                "spike_schemas.py",
                "model_factory.py",
                "orchestrator_agent.py",
                "spike_agent.py",
                "verifier_agent.py",  # Verifier is code-only, no LLM
                "fake_model.py",
            ):
                continue
            match = re.match(r"(\w+)_agent\.py", f.name)
            if match:
                agent_roles.append(match.group(1))

        # Check each role is documented
        missing_docs = []
        for role in agent_roles:
            if (
                role.upper() not in registry_content
                and role.lower() not in registry_content.lower()
            ):
                missing_docs.append(role)

        assert not missing_docs, (
            f"models/REGISTRY.md missing documentation for: {', '.join(missing_docs)}"
        )

    def test_config_has_all_model_vars(self):
        """config.py must define all ADAPTION_MODEL_* variables."""
        config_path = (
            Path(__file__).parent.parent / "src" / "who_broke_it_backend" / "config.py"
        )
        config_content = config_path.read_text()

        # Find all agent files
        agents_dir = (
            Path(__file__).parent.parent / "src" / "who_broke_it_backend" / "agents"
        )
        agent_files = list(agents_dir.glob("*_agent.py"))

        # Extract roles (exclude code-only agents like verifier)
        agent_roles = []
        for f in agent_files:
            if f.name in (
                "base.py",
                "schemas.py",
                "spike_schemas.py",
                "model_factory.py",
                "orchestrator_agent.py",
                "spike_agent.py",
                "verifier_agent.py",  # Verifier is code-only, no LLM
                "fake_model.py",
            ):
                continue
            match = re.match(r"(\w+)_agent\.py", f.name)
            if match:
                agent_roles.append(match.group(1))

        # Check config has each role
        missing = []
        for role in agent_roles:
            attr_name = f"adaption_model_{role}"
            if attr_name not in config_content:
                missing.append(f"{attr_name} for {role}")

        assert not missing, f"config.py missing model config: {', '.join(missing)}"
