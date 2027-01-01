import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import ble_client, button, text_sensor
from esphome.components.esp32 import (
    require_mbedtls_ecp,
    require_mbedtls_tls_extras,
)
from esphome.components.text_sensor import _TEXT_SENSOR_SCHEMA as TEXT_SENSOR_SCHEMA

# button::Button / text_sensor::TextSensor 的 C++ 標頭必須存在於建置目錄
# （自訂元件直接建立 entity，使用者 YAML 不會寫 button:/text_sensor: 區段）
AUTO_LOAD = ["button", "text_sensor"]
DEPENDENCIES = ["ble_client"]

CONF_LTMK = "ltmk"
CONF_STATUS_SENSOR = "status_sensor"

milock_ns = cg.esphome_ns.namespace("milock")

MiLock = milock_ns.class_("MiLock", button.Button, ble_client.BLEClientNode, cg.Component)


def _valid_ltmk(value: str) -> str:
    value = value.strip().lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise cv.Invalid("ltmk must be exactly 64 hex characters (32 bytes)")
    return value


CONFIG_SCHEMA = (
    cv.Schema(
        {
            cv.Required(CONF_LTMK): cv.All(cv.string, _valid_ltmk),
            cv.Optional(CONF_STATUS_SENSOR): TEXT_SENSOR_SCHEMA,
        }
    )
    .extend(button.button_schema(MiLock))
    .extend(cv.COMPONENT_SCHEMA)
    .extend(ble_client.BLE_CLIENT_SCHEMA)
)


async def to_code(config):
    # handshake 直接使用 mbedTLS 的 ECDH (P-256) 與 AES-CCM；
    # ESPHome 預設把 TLS 相關extras（含 CONFIG_MBEDTLS_CCM_C）關掉，須明示要求。
    require_mbedtls_ecp()
    require_mbedtls_tls_extras(("CONFIG_MBEDTLS_CCM_C",))

    var = await ble_client.new_ble_node_component(config)
    await button.register_button(var, config)
    cg.add(var.set_ltmk(config[CONF_LTMK]))
    if CONF_STATUS_SENSOR in config:
        ts = await text_sensor.new_text_sensor(config[CONF_STATUS_SENSOR])
        cg.add(var.set_status_sensor(ts))