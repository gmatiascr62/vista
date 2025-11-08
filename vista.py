import json
import os
import uuid
import contextvars
import base64
import hashlib
from typing import Any, Callable, Dict, List, Optional, Union
from dataclasses import dataclass, field
from urllib.parse import parse_qs
import uvicorn
import asyncio
import inspect
import textwrap
from dotenv import load_dotenv
from cryptography.fernet import Fernet, InvalidToken
from itsdangerous import TimestampSigner, BadSignature


# ============================================
# ⚙️ Configuración
# ============================================

# Cargar variables de entorno desde .env (opcional, para desarrollo local)
load_dotenv()

class Config:
    """
    Sistema de configuración que prioriza Replit Secrets sobre .env
    
    Orden de prioridad:
    1. Replit Secrets (variables de entorno del sistema)
    2. Archivo .env (desarrollo local)
    3. Clave generada aleatoriamente (desarrollo, se pierde al reiniciar)
    """
    
    # Clave secreta para sesiones (cookies encriptadas)
    # En Replit: Usa SESSION_SECRET de Secrets
    # En local: Define SESSION_SECRET en .env o se generará automáticamente
    _session_secret_env = os.getenv("SESSION_SECRET")
    
    if _session_secret_env:
        SESSION_SECRET: str = _session_secret_env
        _secret_source = "environment"
    else:
        # Generar clave criptográficamente segura si no hay secret configurado
        import secrets
        SESSION_SECRET: str = secrets.token_urlsafe(32)
        _secret_source = "auto-generated"
    
    # Puerto del servidor
    PORT: int = int(os.getenv("PORT", "5000"))
    
    # Host del servidor
    HOST: str = os.getenv("HOST", "0.0.0.0")
    
    @classmethod
    def validate(cls):
        """Valida que la configuración sea segura para producción"""
        if cls._secret_source == "auto-generated":
            print("⚠️  ADVERTENCIA: Usando SESSION_SECRET auto-generado.")
            print("⚠️  Las sesiones se perderán al reiniciar el servidor.")
            print("⚠️  Define SESSION_SECRET en Replit Secrets para producción.")
        else:
            print(f"✅ SESSION_SECRET cargado desde {cls._secret_source}")
        return cls


# Validar configuración al importar
Config.validate()


# ============================================
# 🍪 Sistema de Cookies Encriptadas (Sin Starlette)
# ============================================

class SecureCookieManager:
    """
    Maneja cookies encriptadas usando Fernet (encriptación real).
    Reemplaza SessionMiddleware de Starlette sin dependencias pesadas.
    """
    
    def __init__(self, secret_key: str, cookie_name: str = "vista_session", max_age: int = 2592000):
        """
        Args:
            secret_key: Clave secreta para encriptar cookies
            cookie_name: Nombre de la cookie
            max_age: Tiempo de vida de la cookie en segundos (default: 30 días)
        """
        # Fernet requiere una clave de 32 bytes en base64
        # Derivamos la clave desde secret_key usando SHA256
        key_bytes = hashlib.sha256(secret_key.encode()).digest()
        fernet_key = base64.urlsafe_b64encode(key_bytes)
        
        self.fernet = Fernet(fernet_key)
        self.signer = TimestampSigner(secret_key)
        self.cookie_name = cookie_name
        self.max_age = max_age
    
    def load_session(self, cookies: Dict[str, str]) -> dict:
        """
        Carga y desencripta la sesión desde las cookies.
        
        Args:
            cookies: Diccionario de cookies del request
            
        Returns:
            Diccionario con los datos de sesión (vacío si no existe o es inválido)
        """
        cookie_value = cookies.get(self.cookie_name)
        if not cookie_value:
            return {}
        
        try:
            # Primero verificar la firma y timestamp
            unsigned = self.signer.unsign(cookie_value, max_age=self.max_age)
            
            # Luego desencriptar el payload
            decrypted = self.fernet.decrypt(unsigned.encode())
            
            # Deserializar JSON
            session_data = json.loads(decrypted.decode())
            return session_data if isinstance(session_data, dict) else {}
        except (BadSignature, InvalidToken, Exception):
            # Cookie inválida, corrupta, expirada o manipulada
            return {}
    
    def save_session(self, session_data: dict) -> str:
        """
        Encripta y serializa los datos de sesión en un string para cookie.
        
        Args:
            session_data: Diccionario con los datos a guardar
            
        Returns:
            String encriptado y firmado listo para Set-Cookie
        """
        if not session_data:
            return ""
        
        # Serializar a JSON
        json_data = json.dumps(session_data)
        
        # Encriptar con Fernet
        encrypted = self.fernet.encrypt(json_data.encode())
        
        # Firmar con timestamp para expiración
        signed = self.signer.sign(encrypted.decode())
        
        return signed.decode() if isinstance(signed, bytes) else signed
    
    def create_cookie_header(self, session_data: dict, path: str = "/") -> str:
        """
        Crea el header Set-Cookie completo.
        
        Args:
            session_data: Datos a guardar en la cookie
            path: Path de la cookie
            
        Returns:
            String del header Set-Cookie
        """
        cookie_value = self.save_session(session_data)
        if not cookie_value:
            # Borrar cookie si no hay datos
            return f"{self.cookie_name}=; Path={path}; Max-Age=0; HttpOnly; SameSite=Lax"
        
        # Crear cookie con los datos encriptados y firmados
        return (
            f"{self.cookie_name}={cookie_value}; "
            f"Path={path}; "
            f"Max-Age={self.max_age}; "
            f"HttpOnly; "
            f"SameSite=Lax"
        )


# Instancia global del manejador de cookies
_cookie_manager = SecureCookieManager(secret_key=Config.SESSION_SECRET)


# ============================================
# 🍪 Storage con Cookies Encriptadas
# ============================================

# ContextVar para trackear el request actual
_request_contextvar: contextvars.ContextVar[Optional[Any]] = contextvars.ContextVar('request', default=None)


class ReadOnlyDict(dict):
    """Diccionario de solo lectura que lanza error al intentar modificar"""
    def __init__(self, data, reason=""):
        super().__init__(data)
        self._reason = reason
    
    def __setitem__(self, key, value):
        raise RuntimeError(f"No se puede modificar este diccionario: {self._reason}")
    
    def __delitem__(self, key):
        raise RuntimeError(f"No se puede modificar este diccionario: {self._reason}")


class Storage:
    """
    Sistema de almacenamiento similar a NiceGUI.
    
    Proporciona:
    - storage.navegador: Cookies encriptadas compartidas entre todas las pestañas
    """
    
    def __init__(self):
        pass
    
    @property
    def navegador(self) -> Union[ReadOnlyDict, dict]:
        """
        Almacenamiento en cookies encriptadas del navegador.
        
        - Los datos se comparten entre todas las pestañas del mismo navegador
        - Solo se puede modificar antes de enviar la respuesta al cliente
        - Almacenamiento pequeño (4KB máximo por limitación de cookies)
        - Los datos se encriptan automáticamente usando SESSION_SECRET
        
        Ejemplo:
            @app.get("/")
            def index(req):
                # Leer datos
                contador = req.storage.navegador.get("contador", 0)
                
                # Modificar datos (solo antes de devolver Response)
                req.storage.navegador["contador"] = contador + 1
                
                return Response(body=f"Visitas: {contador + 1}")
        """
        request = _request_contextvar.get()
        if request is None:
            raise RuntimeError('storage.navegador solo puede usarse dentro de una petición HTTP')
        
        # Si ya se envió la respuesta, retornar read-only
        if hasattr(request, 'state') and getattr(request.state, 'responded', False):
            return ReadOnlyDict(
                request.session,
                "la respuesta ya fue enviada al navegador, no se pueden hacer más modificaciones"
            )
        
        # Retornar sesión modificable
        return request.session


# Instancia global de storage
storage = Storage()


# ============================================
# 🧩 Generador de HTML estilo Brython
# ============================================

class Tag:
    def __init__(self, tag, *children, **attrs):
        self.tag = tag
        self.children = list(children)
        self.attrs = attrs

    def __call__(self, *children):
        """Permite usar html.div()('contenido') como en Brython."""
        self.children.extend(children)
        return self

    def __le__(self, other):
        """Permite usar page <= html.h1('...')"""
        self.children.append(other)
        return self

    def __str__(self):
        attr_str = " ".join(
            f'{k.replace("_", "-")}="{v}"' for k, v in self.attrs.items()
        )
        if attr_str:
            attr_str = " " + attr_str
        inner = "".join(str(c) for c in self.children)
        return f"<{self.tag}{attr_str}>{inner}</{self.tag}>"

    def __html__(self):
        return str(self)


class HtmlBuilder:
    def __getattr__(self, tag):
        def wrapper(*children, **attrs):
            return Tag(tag, *children, **attrs)
        return wrapper


html = HtmlBuilder()


# ============================================
# 🎨 Layout Helpers (Pico CSS)
# ============================================

def Container(*children, tag="div", class_="", **attrs):
    """
    Crea un contenedor centrado con márgenes (Pico CSS).
    
    Ejemplo:
        Container(
            h1("Mi App"),
            p("Contenido centrado")
        )
    """
    classes = "container"
    if class_:
        classes += f" {class_}"
    return Tag(tag, *children, **{**attrs, "class": classes})


def Grid(*children, tag="div", class_="", **attrs):
    """
    Crea un grid responsive (Pico CSS).
    Las columnas se ajustan automáticamente según el número de hijos.
    
    Ejemplo:
        Grid(
            article("Columna 1"),
            article("Columna 2"),
            article("Columna 3")
        )
    """
    classes = "grid"
    if class_:
        classes += f" {class_}"
    return Tag(tag, *children, **{**attrs, "class": classes})


def Col(*children, tag="article", class_="", **attrs):
    """
    Crea una columna (típicamente dentro de un Grid).
    
    Ejemplo:
        Grid(
            Col(h3("Título"), p("Contenido")),
            Col(h3("Otro"), p("Más contenido"))
        )
    """
    if class_:
        return Tag(tag, *children, **{**attrs, "class": class_})
    return Tag(tag, *children, **attrs)


def Row(*children, tag="div", class_="", **attrs):
    """
    Alias de Grid para mayor claridad semántica.
    """
    return Grid(*children, tag=tag, class_=class_, **attrs)


# ============================================
# 🧠 Decorador para scripts Brython
# ============================================

_current_app_instance = None

def client_script(func: Callable):
    """
    Convierte una función Python normal en un <script type='text/python'> de Brython.
    Inyecta automáticamente la función obtener() para comunicación con el backend.
    Detecta y registra callbacks del backend automáticamente.
    """
    source = inspect.getsource(func)

    # Quitar indentación común
    lines = source.splitlines()
    base_indent = len(lines[0]) - len(lines[0].lstrip())
    clean_lines = [line[base_indent:] for line in lines]

    # Sacar la definición 'def script():'
    body_lines = []
    started = False
    for line in clean_lines:
        if started:
            body_lines.append(line)
        elif line.strip().startswith("def "):
            started = True
    body = "\n".join(body_lines)
    
    # Dedent para eliminar indentación común del cuerpo
    body = textwrap.dedent(body)
    
    # Obtener el frame del caller para acceder a las funciones definidas
    frame = inspect.currentframe().f_back
    local_vars = frame.f_locals
    
    # Detectar callbacks (funciones definidas en el scope local)
    callback_mapping = {}
    if _current_app_instance:
        for name, obj in local_vars.items():
            # Solo registrar funciones reales, no clases, objetos Tag, etc.
            if (callable(obj) and 
                not name.startswith('_') and 
                name != func.__name__ and
                hasattr(obj, '__name__') and
                not isinstance(obj, type) and
                not isinstance(obj, Tag)):
                # Registrar el callback en la app
                callback_id = _current_app_instance.register_callback(obj)
                callback_mapping[name] = callback_id
    
    # Generar el mapping de callbacks como código JavaScript
    callback_map_code = "callback_map = " + json.dumps(callback_mapping) + "\n\n"
    
    obtener_function = """from browser import ajax
import json

def obtener(valor, callback=None):
    def on_complete(req):
        if req.status == 200:
            respuesta = json.loads(req.text)
            return respuesta.get('valor_recibido')
        else:
            print(f"❌ Error: {req.status}")
            return None
    
    def on_error(req):
        print(f"❌ Error de conexión")
        return None
    
    req = ajax.ajax()
    req.bind('complete', on_complete)
    req.bind('error', on_error)
    req.open('POST', '/api/obtener', True)
    req.set_header('Content-Type', 'application/json')
    
    callback_id = None
    if callback:
        # Si callback es un string, buscarlo en callback_map
        if isinstance(callback, str) and callback in callback_map:
            callback_id = callback_map[callback]
        # Si callback es una función, obtener su nombre
        elif hasattr(callback, '__name__') and callback.__name__ in callback_map:
            callback_id = callback_map[callback.__name__]
    
    data = json.dumps({"valor": valor, "callback_id": callback_id})
    req.send(data)

"""
    
    full_script = callback_map_code + obtener_function + body

    return html.script(full_script, type="text/python")


# ===============================
# 📨 Request & Response
# ===============================

@dataclass
class Request:
    method: str
    path: str
    headers: Dict[str, str]
    query_params: Dict[str, List[str]]
    body: bytes
    session: dict = field(default_factory=dict)
    state: Any = None
    
    @property
    def json(self) -> Dict[str, Any]:
        if not self.body:
            return {}
        try:
            return json.loads(self.body.decode())
        except Exception:
            return {}
    
    @property
    def text(self) -> str:
        return self.body.decode() if self.body else ""
    
    @property
    def storage(self) -> Storage:
        """Acceso al sistema de storage desde el request"""
        return storage


@dataclass
class Response:
    status: int = 200
    body: Any = None
    headers: Optional[Dict[str, str]] = None
    
    def __post_init__(self):
        if self.headers is None:
            self.headers = {"Content-Type": "application/json"}


# ===============================
# ⚙️ Vista ASGI Framework
# ===============================

class SimpleState:
    """Clase simple para trackear estado del request"""
    def __init__(self):
        self.responded = False


class Vista:
    def __init__(self, secret_key: Optional[str] = None):
        global _current_app_instance
        self.routes = {}
        self.middleware = []
        self.callbacks = {}
        _current_app_instance = self
        self._register_internal_routes()

    def _register_internal_routes(self):
        def _internal_obtener(req):
            data = req.json
            valor = data.get("valor")
            callback_id = data.get("callback_id")
            
            print(f"🔵 Valor recibido desde Brython: {valor}")
            print(f"🔵 Tipo de dato: {type(valor)}")
            
            if callback_id and callback_id in self.callbacks:
                callback = self.callbacks[callback_id]
                print(f"🟢 Ejecutando callback: {callback.__name__}")
                callback(valor)
            
            return Response(body={
                "success": True,
                "mensaje": f"Valor {valor} recibido correctamente",
                "valor_recibido": valor
            })
        
        self.routes[("POST", "/api/obtener")] = _internal_obtener
    
    def register_callback(self, func: Callable) -> str:
        callback_id = f"{func.__name__}_{id(func)}"
        self.callbacks[callback_id] = func
        return callback_id

    def route(self, path: str, method: str = "GET"):
        def decorator(handler: Callable):
            self.routes[(method.upper(), path)] = handler
            return handler
        return decorator

    def get(self, path: str): return self.route(path, "GET")
    def post(self, path: str): return self.route(path, "POST")
    def put(self, path: str): return self.route(path, "PUT")
    def delete(self, path: str): return self.route(path, "DELETE")

    def use(self, middleware: Callable):
        self.middleware.append(middleware)

    async def __call__(self, scope, receive, send):
        """
        ASGI app principal
        """
        if scope["type"] == "http":
            await self.asgi_app(scope, receive, send)
        else:
            # Para websockets u otros tipos
            await send({
                "type": "http.response.start",
                "status": 404,
                "headers": [[b"content-type", b"text/plain"]],
            })
            await send({
                "type": "http.response.body",
                "body": b"Not supported",
            })
    
    def _parse_cookies(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Parsea cookies del header Cookie"""
        cookie_header = headers.get("cookie", "")
        cookies = {}
        if cookie_header:
            for cookie in cookie_header.split(";"):
                cookie = cookie.strip()
                if "=" in cookie:
                    key, value = cookie.split("=", 1)
                    cookies[key] = value
        return cookies
    
    async def asgi_app(self, scope, receive, send):
        """
        ASGI app interno que maneja requests con cookies propias
        """
        assert scope["type"] == "http"

        method = scope["method"]
        path = scope["path"]
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        query_params = parse_qs(scope.get("query_string", b"").decode())

        # Leer body
        body_bytes = b""
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body_bytes += message.get("body", b"")
                if not message.get("more_body"):
                    break

        # Parsear cookies y cargar sesión
        cookies = self._parse_cookies(headers)
        session_data = _cookie_manager.load_session(cookies)
        
        # Crear ID de sesión si no existe
        if 'id' not in session_data:
            session_data['id'] = str(uuid.uuid4())
        
        # Crear state para trackear si se respondió
        state = SimpleState()
        
        request = Request(
            method=method,
            path=path,
            headers=headers,
            query_params=query_params,
            body=body_bytes,
            session=session_data,
            state=state
        )
        
        # Setear request en ContextVar para que storage.navegador funcione
        token = _request_contextvar.set(request)
        
        try:
            # Middleware personalizados
            for mw in self.middleware:
                result = await mw(request) if asyncio.iscoroutinefunction(mw) else mw(request)
                if isinstance(result, Response):
                    state.responded = True
                    return await self._send(send, result)
                elif isinstance(result, Request):
                    request = result

            # Handler
            handler = self.routes.get((method, path))
            if handler:
                result = await handler(request) if asyncio.iscoroutinefunction(handler) else handler(request)
                response = result if isinstance(result, Response) else Response(body=result)
            else:
                response = Response(404, {"error": "Not Found"})

            state.responded = True
            await self._send(send, response)
        finally:
            # Limpiar ContextVar para evitar leaks entre requests
            _request_contextvar.reset(token)

    async def _send(self, send, response: Response):
        body = response.body

        # Si el cuerpo es HTML Tag, lo envolvemos con estructura base
        if isinstance(body, Tag):
            content = str(body)
            if "<html" not in content:
                content = f"""<!doctype html>
                                        <html lang="es">
                                          <head>
                                            <meta charset="utf-8" />
                                            <meta name="viewport" content="width=device-width,initial-scale=1" />
                                            <title>Vista App</title>
                                            <link rel="stylesheet" href="https://unpkg.com/@picocss/pico@1.*/css/pico.min.css">
                                            <script src="https://cdn.jsdelivr.net/npm/brython@3.10.5/brython.min.js"></script>
                                            <script src="https://cdn.jsdelivr.net/npm/brython@3.10.5/brython_stdlib.js"></script>
                                            <script>window.addEventListener('load', () => {{ brython(); }});</script>
                                          </head>
                                          <body>
                                            {content}
                                          </body>
                                        </html>"""
            body_bytes = content.encode()
            response.headers["Content-Type"] = "text/html; charset=utf-8"

        elif isinstance(body, (dict, list)):
            body_bytes = json.dumps(body).encode()
            response.headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            body_bytes = body.encode()
        else:
            body_bytes = str(body).encode()

        # Obtener request del ContextVar para acceder a la sesión
        request = _request_contextvar.get()
        
        # Preparar headers de la respuesta
        response_headers = list(response.headers.items())
        
        # Agregar cookie de sesión si hay un request (y por tanto sesión)
        if request is not None and hasattr(request, 'session'):
            cookie_header = _cookie_manager.create_cookie_header(request.session)
            response_headers.append(("set-cookie", cookie_header))
        
        await send({
            "type": "http.response.start",
            "status": response.status,
            "headers": [(k.encode(), v.encode()) for k, v in response_headers],
        })
        await send({
            "type": "http.response.body",
            "body": body_bytes,
        })


# ===============================
# 🚀 Ejemplo de uso
# ===============================

app = Vista()

@app.get("/")
def index(req):
    # 🍪 Usar storage.navegador para persistir datos en cookies encriptadas
    # Contador de visitas persistente entre recargas
    visitas = req.storage.navegador.get("visitas", 0)
    print(type(visitas))
    req.storage.navegador["visitas"] = visitas
    print(req.storage.navegador)
    
    # Callback del backend
    def sumar(valor):
        print(f"🟢 Ejecutando sumar() en el backend con valor: {valor}")
        resultado = valor + 100
        print(f"🟢 Resultado: {resultado}")
        return resultado
    
    # Script Brython con interactividad
    @client_script
    def script():
        from browser import document, html
        
        class Estado:
            contador = 0
        
        def al_sumar(ev):
            valores = int(document["numero"].text)
            obtener(valores, "sumar")
            document["numero"].text = str(valores + 1)
        
        def agregar_label(ev):
            Estado.contador += 1
            contenedor = document["contenedor"]
            nueva_label = html.P(f"Item dinámico #{Estado.contador}")
            nueva_label.attrs["class"] = "secondary"
            contenedor <= nueva_label
        
        document["btn-sumar"].bind("click", al_sumar)
        document["btn-agregar"].bind("click", agregar_label)
    
    # Layout usando helpers con sintaxis <= (más plana y legible)
    page = Container(tag="main")
    page <= html.h1("Vista Framework 🚀")
    
    # Badge con contador de visitas (usando storage.navegador)
    badge = html.div(
        f"🍪 Visitas: {visitas}",
        style="text-align: center; padding: 0.5rem; background: var(--primary); color: white; border-radius: 5px; margin-bottom: 1rem;"
    )
    page <= badge
    
    # Columna 1: Contador
    col1 = Col()
    col1 <= html.h3("Contador", id="titulo")
    col1 <= html.p("1", id="numero", style="font-size: 2em; font-weight: bold;")
    col1 <= html.button("Sumar +1", id="btn-sumar")
    
    # Columna 2: Lista Dinámica
    col2 = Col()
    col2 <= html.h3("Lista Dinámica")
    
    contenedor = html.div(id="contenedor")
    contenedor <= html.p("Haz click para agregar items:", class_="secondary")
    col2 <= contenedor
    col2 <= html.button("Agregar Item", id="btn-agregar", class_="outline")
    
    # Grid con las columnas
    grid = Grid()
    grid <= col1
    grid <= col2
    
    page <= grid
    page <= script

    return Response(body=page)
if __name__ == "__main__":
    uvicorn.run("vista:app", port=5000, reload=True)
