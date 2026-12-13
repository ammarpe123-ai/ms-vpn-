package ir.customer.vpn.config

import ir.customer.vpn.tunnel.TunMtu
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxConfigValidatorTest {
    private val validConfig = """
        {
          "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "tun0",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 1500,
            "auto_route": true,
            "strict_route": true,
            "stack": "system"
          }],
          "outbounds": [{"type": "vless", "tag": "proxy"}],
          "route": {"final": "proxy"}
        }
    """.trimIndent()

    @Test
    fun acceptsValidTunConfig() {
        SingBoxConfigValidator.validate(validConfig)
    }

    @Test
    fun acceptsConfigGeneratedByTheVlessConverter() {
        val config = SubscriptionConverter.buildConfig(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&type=ws&path=%2Fedge"
        ).toString()
        SingBoxConfigValidator.validate(config)
    }

    @Test
    fun rejectsOversizedDocumentBeforeParsing() {
        assertRejected("a".repeat(SingBoxConfigValidator.MAX_CONFIG_CHARS + 1))
    }

    @Test
    fun rejectsDeeplyNestedJsonBeforeParsing() {
        val depth = SingBoxConfigValidator.MAX_JSON_DEPTH + 1
        assertRejected("[".repeat(depth) + "]".repeat(depth))
    }

    @Test
    fun rejectsUnbalancedJson() {
        assertRejected("""{"inbounds":[}""")
    }

    @Test
    fun rejectsNonObjectRoot() {
        assertRejected("[]")
    }

    @Test
    fun rejectsMissingEmptyAndNonArrayInbounds() {
        assertRejected("""{"outbounds":[{"type":"direct"}]}""")
        assertRejected("""{"inbounds":[],"outbounds":[{"type":"direct"}]}""")
        assertRejected("""{"inbounds":{},"outbounds":[{"type":"direct"}]}""")
    }

    @Test
    fun requiresAtLeastOneTunInbound() {
        assertRejected("""{"inbounds":[{"type":"mixed"}],"outbounds":[{"type":"direct"}]}""")
    }

    @Test
    fun rejectsTunMtuThatIsNotAnInteger() {
        assertRejected(validConfig.replace("\"mtu\": 1500", "\"mtu\": \"9000\""))
        assertRejected(validConfig.replace("\"mtu\": 1500", "\"mtu\": 1500.5"))
    }

    @Test
    fun rejectsTunMtuOutsideBoundedRange() {
        assertRejected(validConfig.replace("\"mtu\": 1500", "\"mtu\": 100000"))
        assertRejected(validConfig.replace("\"mtu\": 1500", "\"mtu\": 0"))
    }

    @Test
    fun acceptsMtuThatTunMtuWillNormalize() {
        val oversized = validConfig.replace("\"mtu\": 1500", "\"mtu\": 9000")
        SingBoxConfigValidator.validate(oversized)
        val normalized = JSONObject(TunMtu.normalizeConfig(oversized))
        assertEquals(
            TunMtu.DEFAULT,
            normalized.getJSONArray("inbounds").getJSONObject(0).getInt("mtu")
        )
    }

    @Test
    fun rejectsWrongBooleanAndStackTypes() {
        assertRejected(validConfig.replace("\"auto_route\": true", "\"auto_route\": \"yes\""))
        assertRejected(validConfig.replace("\"stack\": \"system\"", "\"stack\": \"unknown\""))
    }

    @Test
    fun rejectsInvalidTunAddresses() {
        assertRejected(validConfig.replace("\"172.19.0.1/30\"", "\"not-an-address\""))
        assertRejected(validConfig.replace("\"172.19.0.1/30\"", "\"172.19.0.1/999\""))
    }

    @Test
    fun rejectsMissingOutboundsAndOutboundWithoutType() {
        assertRejected("""{"inbounds":[{"type":"tun"}]}""")
        assertRejected("""{"inbounds":[{"type":"tun"}],"outbounds":[{"tag":"proxy"}]}""")
    }

    @Test
    fun rejectsTooManyInboundsAndOutbounds() {
        val inbounds = JSONArray()
        repeat(SingBoxConfigValidator.MAX_INBOUNDS + 1) {
            inbounds.put(JSONObject().put("type", "mixed"))
        }
        assertRejected(
            JSONObject()
                .put("inbounds", inbounds)
                .put("outbounds", JSONArray().put(JSONObject().put("type", "direct")))
                .toString()
        )

        val outbounds = JSONArray()
        repeat(SingBoxConfigValidator.MAX_OUTBOUNDS + 1) {
            outbounds.put(JSONObject().put("type", "direct"))
        }
        assertRejected(
            JSONObject()
                .put("inbounds", JSONArray().put(JSONObject().put("type", "tun")))
                .put("outbounds", outbounds)
                .toString()
        )
    }

    @Test
    fun rejectsNonStringRouteFinal() {
        assertRejected(validConfig.replace("\"final\": \"proxy\"", "\"final\": 1"))
    }

    @Test
    fun nestedBracesInsideStringsDoNotCountTowardDepth() {
        SingBoxConfigValidator.validate(
            validConfig.replace("\"tag\": \"tun-in\"", "\"tag\": \"{{{[[[\"")
        )
    }

    private fun assertRejected(config: String) {
        val result = runCatching { SingBoxConfigValidator.validate(config) }
        assertTrue("expected rejection for: ${config.take(80)}", result.isFailure)
        assertTrue(result.exceptionOrNull() is IllegalArgumentException)
    }
}
