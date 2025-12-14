"""
Authentication handlers for IDOR Finder
"""
import jwt
import base64
from typing import Dict, Optional, Any
from loguru import logger
from .session_manager import SessionManager


class AuthHandler:
    """Base authentication handler"""
    
    def __init__(self, session_manager: SessionManager):
        """
        Initialize auth handler
        
        Args:
            session_manager: Session manager instance
        """
        self.session_manager = session_manager
    
    def configure(self, config: Dict[str, Any]):
        """
        Configure authentication
        
        Args:
            config: Authentication configuration
        """
        raise NotImplementedError("Subclasses must implement configure()")
    
    def is_configured(self) -> bool:
        """
        Check if authentication is configured
        
        Returns:
            True if configured, False otherwise
        """
        raise NotImplementedError("Subclasses must implement is_configured()")


class CookieAuthHandler(AuthHandler):
    """Cookie-based authentication handler"""
    
    def __init__(self, session_manager: SessionManager):
        super().__init__(session_manager)
        self.cookie_name: Optional[str] = None
        self.cookie_value: Optional[str] = None
    
    def configure(self, config: Dict[str, Any]):
        """
        Configure cookie authentication
        
        Args:
            config: Configuration with 'cookie_name' and 'cookie_value'
        """
        self.cookie_name = config.get('cookie_name', 'session')
        self.cookie_value = config.get('cookie_value', '')
        
        if self.cookie_value:
            self.session_manager.set_cookie(self.cookie_name, self.cookie_value)
            logger.info(f"Cookie authentication configured: {self.cookie_name}")
        else:
            logger.warning("Cookie value is empty")
    
    def is_configured(self) -> bool:
        """Check if cookie auth is configured"""
        return bool(self.cookie_name and self.cookie_value)


class JWTAuthHandler(AuthHandler):
    """JWT token authentication handler"""
    
    def __init__(self, session_manager: SessionManager):
        super().__init__(session_manager)
        self.token: Optional[str] = None
        self.header_name: str = "Authorization"
    
    def configure(self, config: Dict[str, Any]):
        """
        Configure JWT authentication
        
        Args:
            config: Configuration with 'jwt_token'
        """
        self.token = config.get('jwt_token', '')
        self.header_name = config.get('header_name', 'Authorization')
        
        if self.token:
            # Add Bearer prefix if not present
            token_value = self.token if self.token.startswith('Bearer ') else f'Bearer {self.token}'
            self.session_manager.set_header(self.header_name, token_value)
            logger.info("JWT authentication configured")
            
            # Try to decode and log token info (for debugging)
            try:
                decoded = jwt.decode(self.token.replace('Bearer ', ''), 
                                   options={"verify_signature": False})
                logger.debug(f"JWT payload: {decoded}")
            except Exception as e:
                logger.warning(f"Could not decode JWT: {e}")
        else:
            logger.warning("JWT token is empty")
    
    def is_configured(self) -> bool:
        """Check if JWT auth is configured"""
        return bool(self.token)


class BearerAuthHandler(AuthHandler):
    """Bearer token authentication handler"""
    
    def __init__(self, session_manager: SessionManager):
        super().__init__(session_manager)
        self.token: Optional[str] = None
    
    def configure(self, config: Dict[str, Any]):
        """
        Configure Bearer token authentication
        
        Args:
            config: Configuration with 'bearer_token'
        """
        self.token = config.get('bearer_token', '')
        
        if self.token:
            # Add Bearer prefix if not present
            token_value = self.token if self.token.startswith('Bearer ') else f'Bearer {self.token}'
            self.session_manager.set_header('Authorization', token_value)
            logger.info("Bearer token authentication configured")
        else:
            logger.warning("Bearer token is empty")
    
    def is_configured(self) -> bool:
        """Check if Bearer auth is configured"""
        return bool(self.token)


class BasicAuthHandler(AuthHandler):
    """Basic authentication handler"""
    
    def __init__(self, session_manager: SessionManager):
        super().__init__(session_manager)
        self.username: Optional[str] = None
        self.password: Optional[str] = None
    
    def configure(self, config: Dict[str, Any]):
        """
        Configure Basic authentication
        
        Args:
            config: Configuration with 'username' and 'password'
        """
        self.username = config.get('username', '')
        self.password = config.get('password', '')
        
        if self.username and self.password:
            # Create Basic auth header
            credentials = f"{self.username}:{self.password}"
            encoded = base64.b64encode(credentials.encode()).decode()
            self.session_manager.set_header('Authorization', f'Basic {encoded}')
            logger.info(f"Basic authentication configured for user: {self.username}")
        else:
            logger.warning("Username or password is empty")
    
    def is_configured(self) -> bool:
        """Check if Basic auth is configured"""
        return bool(self.username and self.password)


class CustomHeaderAuthHandler(AuthHandler):
    """Custom header authentication handler"""
    
    def __init__(self, session_manager: SessionManager):
        super().__init__(session_manager)
        self.headers: Dict[str, str] = {}
    
    def configure(self, config: Dict[str, Any]):
        """
        Configure custom header authentication
        
        Args:
            config: Configuration with 'custom_headers' dictionary
        """
        self.headers = config.get('custom_headers', {})
        
        if self.headers:
            self.session_manager.set_headers(self.headers)
            logger.info(f"Custom headers configured: {list(self.headers.keys())}")
        else:
            logger.warning("No custom headers provided")
    
    def is_configured(self) -> bool:
        """Check if custom headers are configured"""
        return bool(self.headers)


class AuthManager:
    """Manages authentication for scanning"""
    
    def __init__(self, session_manager: SessionManager):
        """
        Initialize auth manager
        
        Args:
            session_manager: Session manager instance
        """
        self.session_manager = session_manager
        self.handlers: Dict[str, AuthHandler] = {
            'cookie': CookieAuthHandler(session_manager),
            'jwt': JWTAuthHandler(session_manager),
            'bearer': BearerAuthHandler(session_manager),
            'basic': BasicAuthHandler(session_manager),
            'custom': CustomHeaderAuthHandler(session_manager)
        }
        self.current_handler: Optional[AuthHandler] = None
    
    def configure(self, auth_config: Dict[str, Any]):
        """
        Configure authentication based on config
        
        Args:
            auth_config: Authentication configuration
        """
        if not auth_config.get('enabled', False):
            logger.info("Authentication disabled")
            return
        
        auth_type = auth_config.get('type', 'cookie').lower()
        
        if auth_type not in self.handlers:
            logger.error(f"Unknown authentication type: {auth_type}")
            return
        
        handler = self.handlers[auth_type]
        handler.configure(auth_config)
        
        if handler.is_configured():
            self.current_handler = handler
            logger.info(f"Authentication configured: {auth_type}")
        else:
            logger.warning(f"Authentication type '{auth_type}' not properly configured")
    
    def is_authenticated(self) -> bool:
        """
        Check if authentication is configured
        
        Returns:
            True if authenticated, False otherwise
        """
        return self.current_handler is not None and self.current_handler.is_configured()
    
    def get_auth_type(self) -> Optional[str]:
        """
        Get current authentication type
        
        Returns:
            Authentication type or None
        """
        if self.current_handler:
            for auth_type, handler in self.handlers.items():
                if handler == self.current_handler:
                    return auth_type
        return None
