from google.auth.transport import requests
from google.oauth2 import id_token
from accounts.models import User
from django.contrib.auth import authenticate
from django.conf import settings
from rest_framework.exceptions import AuthenticationFailed


# Class to handle Google token validation
class Google():
    @staticmethod
    def validate(access_token):
        """
        Validates the Google OAuth2 token.
        Returns user info if valid, otherwise an error message.
        """
        try:
            id_info = id_token.verify_oauth2_token(access_token, requests.Request())
            
            if 'accounts.google.com' in id_info['iss']:
                return id_info
        except Exception as e:
            return "Token is invalid or has expired"


# Function to login a social user
def login_social_user(email, password):
    """
    Authenticates user using email and password,
    then returns their tokens and basic profile info.
    """
    user = authenticate(email=email, password=password)  # Standard Django authentication

    if not user:
        raise AuthenticationFailed("Invalid credentials or user not found.")

    # Get user's tokens (access and refresh)
    user_tokens = user.tokens()

    return {
        'email': user.email,
        'full_name': user.get_full_name, 
        'access_token': str(user_tokens.get('access')),
        'refresh_token': str(user_tokens.get('refresh'))
    }


# Function to register or login a user authenticated via a social provider (like Google)
def register_social_user(provider, email, first_name, last_name):
    """
    Registers a new user using social login credentials.
    If user already exists, logs them in if the provider matches.
    """
    user = User.objects.filter(email=email)

    if user.exists():
        if provider == user[0].auth_provider:
            return login_social_user(email, settings.SOCIAL_AUTH_PASSWORD)
        else:
            raise AuthenticationFailed(
                detail=f"Please continue your login using {user[0].auth_provider}"
            )
    else:
        new_user = {
            'email': email,
            'first_name': first_name,
            'last_name': last_name,
            'password': settings.SOCIAL_AUTH_PASSWORD  # Using a fixed password for social accounts
        }

        # Create user in the database
        register_user = User.objects.create_user(**new_user)
        register_user.auth_provider = provider  # Set the social provider (e.g., Google)
        register_user.is_verified = True        # Mark user as verified (since social login is trusted)
        register_user.save()

        return login_social_user(email=register_user.email, password=settings.SOCIAL_AUTH_PASSWORD)
