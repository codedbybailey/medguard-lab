from medguard.config import POLICIES


def is_allowed(role, permission, policies=None):
    """Default deny: an unknown role or permission never grants access."""
    return permission in (POLICIES if policies is None else policies).get(role, set())
