package ir.customer.vpn.config

import org.json.JSONArray
import org.json.JSONObject

/**
 * Strict, bounded validation for a sing-box document received from the API or a
 * debug subscription. It runs before MTU normalization and before the native
 * libbox validator so malformed or hostile JSON cannot reach either step.
 */
object SingBoxConfigValidator {
    const val MAX_CONFIG_CHARS = 512 * 1024
    const val MAX_JSON_DEPTH = 32
    const val MAX_INBOUNDS = 64
    const val MAX_OUTBOUNDS = 512
    const val MIN_MTU = 576
    const val MAX_MTU = 9000

    private val INTERFACE_NAME = Regex("[A-Za-z0-9_.-]{1,32}")
    private val CIDR = Regex("[0-9A-Fa-f:.]{2,45}/[0-9]{1,3}")
    private val STACKS = setOf("system", "gvisor", "mixed")
    private val BOOLEAN_TUN_KEYS = listOf(
        "auto_route",
        "strict_route",
        "sniff",
        "endpoint_independent_nat",
        "include_android_addrs"
    )
    private val CIDR_TUN_KEYS = listOf("address", "route_address", "route_exclude_address")
    private val STRING_LIST_TUN_KEYS = listOf(
        "include_package",
        "exclude_package",
        "include_uid",
        "exclude_uid"
    )

    fun validate(config: String) {
        require(config.isNotBlank()) { "پیکربندی اتصال خالی است." }
        require(config.length <= MAX_CONFIG_CHARS) { "حجم پیکربندی بیش از حد مجاز است." }
        require(hasBoundedNesting(config, MAX_JSON_DEPTH)) {
            "ساختار JSON پیکربندی بیش از حد تودرتو یا نامتوازن است."
        }

        val root = try {
            JSONObject(config)
        } catch (_: Exception) {
            throw IllegalArgumentException("ساختار JSON پیکربندی معتبر نیست.")
        }

        val inbounds = root.optJSONArray("inbounds")
            ?: throw IllegalArgumentException("فهرست inbounds در پیکربندی وجود ندارد.")
        require(inbounds.length() in 1..MAX_INBOUNDS) {
            "تعداد inbounds پیکربندی معتبر نیست."
        }
        var tunCount = 0
        for (index in 0 until inbounds.length()) {
            val inbound = inbounds.optJSONObject(index)
                ?: throw IllegalArgumentException("ساختار یکی از inbounds معتبر نیست.")
            val type = inbound.optString("type").trim()
            require(type.isNotEmpty()) { "نوع یکی از inbounds مشخص نشده است." }
            if (type.equals("tun", ignoreCase = true)) {
                tunCount++
                validateTunInbound(inbound)
            }
        }
        require(tunCount > 0) { "پیکربندی باید حداقل یک inbound از نوع tun داشته باشد." }

        val outbounds = root.optJSONArray("outbounds")
            ?: throw IllegalArgumentException("فهرست outbounds در پیکربندی وجود ندارد.")
        require(outbounds.length() in 1..MAX_OUTBOUNDS) {
            "تعداد outbounds پیکربندی معتبر نیست."
        }
        for (index in 0 until outbounds.length()) {
            val outbound = outbounds.optJSONObject(index)
                ?: throw IllegalArgumentException("ساختار یکی از outbounds معتبر نیست.")
            require(outbound.optString("type").trim().isNotEmpty()) {
                "نوع یکی از outbounds مشخص نشده است."
            }
        }

        root.optJSONObject("route")?.let { route ->
            val final = route.opt("final")
            require(final == null || final is String) { "مقدار final در route معتبر نیست." }
        }
    }

    private fun validateTunInbound(inbound: JSONObject) {
        if (inbound.has("tag")) {
            val tag = inbound.opt("tag")
            require(tag is String && tag.isNotBlank() && tag.length <= 64) {
                "نام TUN معتبر نیست."
            }
        }
        if (inbound.has("interface_name")) {
            val name = inbound.opt("interface_name")
            require(name is String && INTERFACE_NAME.matches(name)) {
                "نام رابط TUN معتبر نیست."
            }
        }
        if (inbound.has("mtu")) {
            val value = inbound.opt("mtu")
            require(value is Int || value is Long) { "مقدار MTU باید عدد صحیح باشد." }
            val mtu = (value as Number).toLong()
            require(mtu in MIN_MTU.toLong()..MAX_MTU.toLong()) {
                "مقدار MTU خارج از محدوده مجاز است."
            }
        }
        BOOLEAN_TUN_KEYS.forEach { key ->
            if (inbound.has(key)) {
                require(inbound.opt(key) is Boolean) { "مقدار $key در TUN معتبر نیست." }
            }
        }
        if (inbound.has("stack")) {
            val stack = inbound.opt("stack")
            require(stack is String && stack.lowercase() in STACKS) {
                "نوع stack در TUN پشتیبانی نمی‌شود."
            }
        }
        CIDR_TUN_KEYS.forEach { key ->
            if (inbound.has(key)) validateCidrArray(inbound.optJSONArray(key), key)
        }
        STRING_LIST_TUN_KEYS.forEach { key ->
            if (inbound.has(key)) validateStringArray(inbound.optJSONArray(key), key)
        }
    }

    private fun validateCidrArray(array: JSONArray?, key: String) {
        require(array != null && array.length() in 1..256) {
            "فهرست $key در TUN معتبر نیست."
        }
        for (index in 0 until array.length()) {
            val item = array.opt(index)
            require(item is String && CIDR.matches(item)) { "مقدار $key در TUN معتبر نیست." }
            val prefix = item.substringAfter('/').toIntOrNull()
            require(prefix != null && prefix in 0..128) {
                "پیشوند $key در TUN معتبر نیست."
            }
        }
    }

    private fun validateStringArray(array: JSONArray?, key: String) {
        require(array != null && array.length() in 1..1024) {
            "فهرست $key در TUN معتبر نیست."
        }
        for (index in 0 until array.length()) {
            val item = array.opt(index)
            require(item is String && item.isNotBlank() && item.length <= 128) {
                "مقدار $key در TUN معتبر نیست."
            }
        }
    }

    /**
     * Counts structural nesting without parsing so deeply nested input is
     * rejected before org.json can recurse and overflow the stack.
     */
    internal fun hasBoundedNesting(text: String, maxDepth: Int): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (char in text) {
            if (inString) {
                when {
                    escaped -> escaped = false
                    char == '\\' -> escaped = true
                    char == '"' -> inString = false
                }
                continue
            }
            when (char) {
                '"' -> inString = true
                '{', '[' -> {
                    depth++
                    if (depth > maxDepth) return false
                }
                '}', ']' -> {
                    depth--
                    if (depth < 0) return false
                }
            }
        }
        return depth == 0
    }
}
