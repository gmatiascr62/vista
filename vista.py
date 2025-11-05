import json
from typing import Any, Callable, Dict, List
from dataclasses import dataclass
from urllib.parse import parse_qs
import uvicorn
import asyncio
import inspect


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
# 🧠 Decorador para scripts Brython
# ============================================

def client_script(func: Callable):
    """
    Convierte una función Python en un <script type='text/python'> autocontenido.
    Asume que la función usa 'from browser import ...' dentro de su cuerpo,
    O lo inyecta automáticamente si no está.
    """
    source = inspect.getsource(func)
    lines = source.splitlines()
    
    # Eliminar la línea 'def nombre(...):'
    body_lines = []
    for line in lines[1:]:
        if line.strip().startswith("def ") or line.strip() == "":
            continue
        body_lines.append(line)
    
    # Calcular indentación mínima para dedentar bien
    non_empty = [line for line in body_lines if line.strip()]
    if non_empty:
        base_indent = len(non_empty[0]) - len(non_empty[0].lstrip())
        body_lines = [line[base_indent:] if line else line for line in body_lines]
    
    body = "\n".join(body_lines).strip()

    # Asegurar que tenga los imports comunes (opcional, pero útil)
    if "from browser import" not in body and "import browser" not in body:
        body = "from browser import document, html\n" + body

    return html.script(body, type="text/python")


#def client_script(func: Callable):
#    """
#    Convierte una función Python normal en un <script type='text/python'> de Brython.
#    """
#    source = inspect.getsource(func)

#    # Quitar indentación común
#    lines = source.splitlines()
#    base_indent = len(lines[0]) - len(lines[0].lstrip())
#    clean_lines = [line[base_indent:] for line in lines]

#    # Sacar la definición 'def script():'
#    body_lines = []
#    started = False
#    for line in clean_lines:
#        if started:
#            body_lines.append(line)
#        elif line.strip().startswith("def "):
#            started = True
#    body = "\n".join(body_lines)
#    funcion = " from browser import document def  hola(): print('entro a la funcion')"

#    return html.script(body, type="text/python")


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


@dataclass
class Response:
    status: int = 200
    body: Any = None
    headers: Dict[str, str] = None
    
    def __post_init__(self):
        if self.headers is None:
            self.headers = {"Content-Type": "application/json"}


# ===============================
# ⚙️ Vista ASGI Framework
# ===============================

class Vista:
    def __init__(self):
        self.routes = {}
        self.middleware = []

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

        request = Request(method, path, headers, query_params, body_bytes)

        # Middleware
        for mw in self.middleware:
            result = await mw(request) if asyncio.iscoroutinefunction(mw) else mw(request)
            if isinstance(result, Response):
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

        await self._send(send, response)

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

        await send({
            "type": "http.response.start",
            "status": response.status,
            "headers": [(k.encode(), v.encode()) for k, v in response.headers.items()],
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
    page = html.main()

    titulo = html.h1("Hola mundo con @client_script 🚀", id="titulo")
    boton = html.button("Sumar", id="boton")
    salida = html.p("Esperando saludo...", id="mensaje")
    numero = html.p("1", id="numero")
    otro = html.div(id="contenedor")  # <--- cambié a <div> para que pueda contener los labels

    @client_script
    def script():
        from browser import document, html
    
        def hola():
            print('entro a la funcion')
    
        def al_apretar(ev):
            document["mensaje"].text = "¡Hola desde un script decorado! 🐍"
            valor = int(document["numero"].text)
            hola()
            document["numero"].text = str(valor + 1)
            document["titulo"].text = "juju"
    
            contenedor = document["contenedor"]
            for i in range(6):
                label = html.LABEL(f"Label {i+1}")
                contenedor <= label
                contenedor <= html.BR()
    
        document["boton"].bind("click", al_apretar)
        
    
    #@client_script
#    def script():
#        from browser import document, html
#        
#        def al_apretar(ev):
#            # Cambiar textos existentes
#            document["mensaje"].text = "¡Hola desde un script decorado! 🐍"
#            valor = int(document["numero"].text)
#            hola()
#            document["numero"].text = str(valor + 1)
#            document["titulo"].text = "juju"
#        
#            # Agregar nuevos labels dinámicamente
#            contenedor = document["contenedor"]
#            for i in range(6):
#                label = html.LABEL(f"Label {i+1}")
#                contenedor <= label
#                contenedor <= html.BR()  # salto de línea
#        
#        document["boton"].bind("click", al_apretar)
#        

    page <= titulo
    page <= boton
    page <= salida
    page <= numero
    page <= otro
    page <= script

    return Response(body=page)
if __name__ == "__main__":
    uvicorn.run("vista:app", port=8000, reload=True)