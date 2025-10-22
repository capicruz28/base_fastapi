# app/api/v1/endpoints/auth.py
"""
Módulo de endpoints para la gestión de la autenticación de usuarios (Login, Logout, Refresh Token).

Este módulo maneja el flujo de autenticación basado en JWT y cookies seguras.

Características principales:
- **Login:** Verifica credenciales, genera un Access Token y un Refresh Token (establecido en cookie HttpOnly).
- **Me:** Permite al usuario obtener su información y roles usando el Access Token.
- **Refresh:** Genera un nuevo Access Token usando el Refresh Token de la cookie (implementando rotación de refresh token).
- **Logout:** Elimina la cookie del Refresh Token para cerrar la sesión.
- **✅ NUEVO: Detección de cliente:** Diferencia entre peticiones web y móvil mediante header X-Client-Type.
"""
from fastapi import APIRouter, HTTPException, status, Depends, Response, Request
from fastapi.security import OAuth2PasswordRequestForm

from app.schemas.auth import Token, UserDataWithRoles
from app.core.auth import (
    authenticate_user,
    create_access_token,
    create_refresh_token,
    get_current_user,
    get_current_user_from_refresh,
)
from app.core.config import settings
from app.core.logging_config import get_logger
from app.services.usuario_service import UsuarioService

router = APIRouter()
logger = get_logger(__name__)


# ✅ NUEVO: Función para detectar tipo de cliente
def get_client_type(request: Request) -> str:
    """
    Detecta el tipo de cliente desde el header X-Client-Type.
    
    Args:
        request: Objeto Request de FastAPI
        
    Returns:
        str: 'web' o 'mobile'
    """
    client_type = request.headers.get("X-Client-Type", "web").lower()
    if client_type not in ["web", "mobile"]:
        logger.warning(f"Tipo de cliente desconocido: '{client_type}', usando 'web' por defecto")
        return "web"
    logger.debug(f"Cliente detectado: {client_type}")
    return client_type


# ----
# --- Endpoint para Login ---
# ----
@router.post(
    "/login/",
    response_model=Token,
    summary="Autenticar usuario y obtener token",
    description="""
    Verifica credenciales (nombre de usuario/email y contraseña) proporcionadas mediante formulario `OAuth2PasswordRequestForm`. 
    Genera un **Access Token** (retornado en el cuerpo de la respuesta) y un **Refresh Token**.
    
    **✅ NUEVO - Estrategia de tokens según cliente:**
    - **Web (X-Client-Type: web):** Access Token en JSON, Refresh Token en HttpOnly cookie
    - **Móvil (X-Client-Type: mobile):** Ambos tokens en JSON (sin cookie)
    
    Retorna los datos básicos del usuario, incluyendo sus roles.

    **Respuestas:**
    - 200: Autenticación exitosa y tokens generados.
    - 401: Credenciales inválidas.
    - 500: Error interno del servidor durante el proceso.
    """
)
async def login(
    request: Request,  # ✅ NUEVO: Para detectar tipo de cliente
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends()
):
    """
    Realiza la autenticación del usuario y emite los tokens de sesión.

    Args:
        request: Objeto Request para detectar tipo de cliente
        response: Objeto Response de FastAPI para manipular cookies.
        form_data: Objeto de formulario con `username` y `password` para autenticar.

    Returns:
        Token: Objeto que contiene el Access Token, tipo de token y los datos completos del usuario (`UserDataWithRoles`).

    Raises:
        HTTPException: Si la autenticación falla (401) o por un error interno (500).
    """
    usuario_service = UsuarioService()
    
    try:
        # ✅ NUEVO: Detectar tipo de cliente
        client_type = get_client_type(request)
        
        # 1) Autenticación (maneja 401 si falla)
        user_base_data = await authenticate_user(form_data.username, form_data.password)

        # 2) Roles
        user_id = user_base_data.get('usuario_id')
        user_role_names = await usuario_service.get_user_role_names(user_id=user_id)

        user_full_data = {**user_base_data, "roles": user_role_names}

        # 3) Tokens
        access_token = create_access_token(data={"sub": form_data.username})
        refresh_token = create_refresh_token(data={"sub": form_data.username})

        # ✅ NUEVO: Lógica diferenciada según tipo de cliente
        response_data = {
            "access_token": access_token,
            "token_type": "bearer",
            "user_data": user_full_data
        }
        
        if client_type == "web":
            # 4a) WEB: Refresh en HttpOnly cookie, Access en JSON
            response.set_cookie(
                key=settings.REFRESH_COOKIE_NAME,
                value=refresh_token,
                httponly=True,  # ✅ Protege contra XSS
                secure=settings.COOKIE_SECURE,  # ✅ True en producción (HTTPS)
                samesite=settings.COOKIE_SAMESITE,  # ✅ 'strict' en prod, 'lax' en dev
                max_age=settings.REFRESH_COOKIE_MAX_AGE,
                path="/",
                domain=settings.COOKIE_DOMAIN,  # ✅ Dominio específico en producción
            )
            logger.info(f"Usuario {form_data.username} autenticado exitosamente (WEB) - Refresh en cookie")
            
        else:  # mobile
            # 4b) MÓVIL: Ambos tokens en JSON (sin cookie)
            response_data["refresh_token"] = refresh_token
            logger.info(f"Usuario {form_data.username} autenticado exitosamente (MOBILE) - Ambos tokens en JSON")

        return response_data

    except HTTPException:
        # Re-lanza 401 si proviene de authenticate_user
        raise
    except Exception as e:
        logger.exception(f"Error inesperado en /login/ para usuario {form_data.username}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Ocurrió un error inesperado durante el proceso de login."
        )


# ----
# --- Endpoint para Obtener Usuario Actual (Me) ---
# ----
@router.get(
    "/me/",
    response_model=UserDataWithRoles,
    summary="Obtener usuario actual",
    description="""
    Retorna los datos completos del usuario autenticado, incluyendo roles y metadatos. 
    Requiere un **Access Token válido** en el header `Authorization: Bearer <token>`.

    **Permisos requeridos:**
    - Autenticación (Access Token válido).

    **Respuestas:**
    - 200: Datos del usuario actual recuperados.
    - 401: Token inválido o expirado.
    - 500: Error interno del servidor.
    """
)
async def get_me(current_user: dict = Depends(get_current_user)):
    """
    Recupera los datos del usuario identificado por el Access Token.

    Args:
        current_user: Diccionario con los datos del usuario extraídos del Access Token (proporcionado por `get_current_user`).

    Returns:
        UserDataWithRoles: Objeto con todos los datos del usuario, incluyendo roles.

    Raises:
        HTTPException: Si el token es inválido o expirado (401), o error interno (500).
    """
    logger.info(f"Solicitud /me/ recibida para usuario: {current_user.get('nombre_usuario')}")
    try:
        usuario_service = UsuarioService()
        user_id = current_user.get('usuario_id')
        # Obtener roles, que es la información extra
        user_role_names = await usuario_service.get_user_role_names(user_id=user_id)
        user_full_data = {**current_user, "roles": user_role_names}
        return user_full_data
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error en /me/: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error obteniendo datos del usuario"
        )


# ----
# --- Endpoint para Refrescar Access Token ---
# ----
@router.post(
    "/refresh/",
    response_model=Token,
    summary="Refrescar Access Token",
    description="""
    Genera un nuevo Access Token usando el **Refresh Token**.
    
    **✅ NUEVO - Estrategia según cliente:**
    - **Web (X-Client-Type: web):** Lee Refresh Token de cookie HttpOnly, devuelve nuevo Access en JSON y rota Refresh en cookie
    - **Móvil (X-Client-Type: mobile):** Lee Refresh Token del body, devuelve ambos tokens en JSON
    
    Además, **rota el Refresh Token** (emite uno nuevo y lo reemplaza) para mayor seguridad.

    **Respuestas:**
    - 200: Tokens refrescados exitosamente.
    - 401: Refresh Token ausente, inválido o expirado.
    - 500: Error interno del servidor.
    """
)
async def refresh_access_token(
    request: Request,
    response: Response,
    current_user: dict = Depends(get_current_user_from_refresh)
):
    """
    Genera un nuevo Access Token y rota el Refresh Token.

    Args:
        request: Objeto Request para inspeccionar cookies y headers
        response: Objeto Response para establecer la nueva cookie HttpOnly.
        current_user: Payload del Refresh Token validado (proporcionado por `get_current_user_from_refresh`).

    Returns:
        Token: Objeto que contiene el nuevo Access Token y tipo de token.

    Raises:
        HTTPException: Si el token es inválido (401) o error interno (500).
    """
    try:
        # ✅ NUEVO: Detectar tipo de cliente
        client_type = get_client_type(request)
        
        username = current_user.get("nombre_usuario")
        if not username:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Usuario no válido en el refresh token")

        # 1) Generar nuevo Access Token
        new_access_token = create_access_token(data={"sub": username})

        # 2) Rotar Refresh Token (emitir uno nuevo)
        new_refresh_token = create_refresh_token(data={"sub": username})
        
        response_data = {
            "access_token": new_access_token,
            "token_type": "bearer",
            "user_data": None
        }
        
        # ✅ NUEVO: Lógica diferenciada según tipo de cliente
        if client_type == "web":
            # WEB: Nuevo refresh en cookie
            response.set_cookie(
                key=settings.REFRESH_COOKIE_NAME,
                value=new_refresh_token,
                httponly=True,  # ✅ Protege contra XSS
                secure=settings.COOKIE_SECURE,  # ✅ True en producción
                samesite=settings.COOKIE_SAMESITE,  # ✅ 'strict' en prod, 'lax' en dev
                max_age=settings.REFRESH_COOKIE_MAX_AGE,
                path="/",
                domain=settings.COOKIE_DOMAIN,  # ✅ Dominio específico
            )
            logger.info(f"[REFRESH-WEB] Token refrescado exitosamente para usuario: {username}")
        else:  # mobile
            # MÓVIL: Nuevo refresh en JSON
            response_data["refresh_token"] = new_refresh_token
            logger.info(f"[REFRESH-MOBILE] Token refrescado exitosamente para usuario: {username}")
        
        return response_data
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error en /refresh/: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error al refrescar el token"
        )


# ----
# --- Endpoint para Cerrar Sesión (Logout) ---
# ----
@router.post(
    "/logout/",
    summary="Cerrar sesión",
    description="""
    Cierra la sesión del usuario eliminando el **Refresh Token** de la cookie del navegador. 
    Esto invalida la capacidad de obtener nuevos Access Tokens.

    **Respuestas:**
    - 200: Cookie eliminada exitosamente.
    """
)
async def logout(response: Response):
    """
    Cierra la sesión eliminando la cookie del Refresh Token.

    Args:
        response: Objeto Response de FastAPI para manipular cookies.

    Returns:
        Dict[str, str]: Mensaje de éxito.

    Raises:
        None (Esta operación es idempotente y no suele fallar con un código de error de cliente/servidor).
    """
    # ✅ MEJORA: Eliminar cookie con todos los parámetros correctos
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path="/",
        samesite=settings.COOKIE_SAMESITE,
        domain=settings.COOKIE_DOMAIN,  # ✅ Mismo dominio que al crear
    )
    logger.info("Usuario cerró sesión exitosamente")
    return {"message": "Sesión cerrada exitosamente"}