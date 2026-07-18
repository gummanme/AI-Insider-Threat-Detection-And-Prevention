class AuthException(Exception):
    """Base exception for all domain-related authentication errors."""
    def __init__(self, message: str = "Authentication error occurred"):
        self.message = message
        super().__init__(self.message)


class InvalidCredentialsError(AuthException):
    def __init__(self, message: str = "Invalid email or password"):
        super().__init__(message)


class UserAlreadyExistsError(AuthException):
    def __init__(self, message: str = "User with this email already exists"):
        super().__init__(message)


class UserNotFoundError(AuthException):
    def __init__(self, message: str = "User not found"):
        super().__init__(message)


class InactiveUserError(AuthException):
    def __init__(self, message: str = "User account is disabled"):
        super().__init__(message)


class TokenExpiredError(AuthException):
    def __init__(self, message: str = "Token has expired"):
        super().__init__(message)


class InvalidTokenError(AuthException):
    def __init__(self, message: str = "Token is invalid or revoked"):
        super().__init__(message)


class PermissionDeniedError(AuthException):
    def __init__(self, message: str = "Permission denied"):
        super().__init__(message)
