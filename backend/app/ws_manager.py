"""WebSocket connection manager for real-time alert streaming."""

from typing import List

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict) -> None:
        if message.get("type") == "alert" and isinstance(message.get("data"), dict):
            alert = message["data"]
            attack_label = str(alert.get("attack_type", "unknown"))
            normalized_prediction = "attack" if attack_label.lower() not in ("benign", "normal") else "benign"
            message = {
                **message,
                "timestamp": alert.get("created_at"),
                "attack_label": attack_label,
                "prediction": normalized_prediction,
            }
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)


manager = ConnectionManager()
