package net.i2p.util;

import org.junit.Before;
import org.junit.Test;

import net.i2p.I2PAppContext;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

/** The user interface shows the brand in place of "I2P" as a whole word. */
public class TranslateBrandTest {
    private static final String BUNDLE = "net.i2p.util.nonexistent.messages";
    private I2PAppContext ctx;

    @Before
    public void setUp() {
        ctx = mock(I2PAppContext.class);
        when(ctx.getProperty(Translate.PROP_LANG)).thenReturn("en");
        brand(Translate.DEFAULT_BRAND);
    }

    private void brand(String b) {
        when(ctx.getProperty(Translate.PROP_BRAND, Translate.DEFAULT_BRAND)).thenReturn(b);
    }

    private String t(String s) {
        return Translate.getString(s, ctx, BUNDLE);
    }

    @Test
    public void wholeWordsAreReplaced() {
        assertEquals("Enrogel Router Console", t("I2P Router Console"));
        assertEquals("Restart Enrogel.", t("Restart I2P."));
        assertEquals("Enrogel's network", t("I2P's network"));
        assertEquals("Enrogel-Router", t("I2P-Router"));
        assertEquals("(Enrogel)", t("(I2P)"));
        assertEquals("<b>Enrogel</b> Services", t("<b>I2P</b> Services"));
    }

    @Test
    public void namesPathsAndSettingsAreLeftAlone() {
        String[] same = {
            "I2CP port", "I2PFoo", "Copy I2P.jar to /opt/I2P/",
            "set routerconsole.brand=I2P", "http://i2p-projekt.i2p/", "$I2P/lib", "MyI2P", "C:\\I2P\\x",
        };
        for (String s : same)
            assertEquals(s, t(s));
    }

    @Test
    public void appNamesBuiltOnI2PGetPlainNames() {
        assertEquals("Snark has stopped", t("I2PSnark has stopped"));
        assertEquals("Snark's known list", t("I2PSnark's known list"));
        assertEquals("the main Tunnel Manager page", t("the main I2PTunnel page"));
        assertEquals("Remote Control RPC Service", t("I2PControl RPC Service"));
        assertEquals("/i2psnark/ and I2PSnarkServlet", t("/i2psnark/ and I2PSnarkServlet"));
        brand("I2P");
        assertEquals("I2PSnark has stopped", t("I2PSnark has stopped"));
    }

    @Test
    public void parametersAreNeverChanged() {
        assertEquals("I2P uses Enrogel", Translate.getString("{0} uses I2P", ctx, BUNDLE, "I2P"));
        assertEquals("2 Enrogel peers", Translate.getString(2, "one I2P peer", "{0} I2P peers", ctx, BUNDLE));
    }

    @Test
    public void brandingCanBeTurnedOff() {
        brand("I2P");
        assertEquals("I2P Router Console", t("I2P Router Console"));
        assertEquals("I2P", Translate.getBrand(ctx));
        brand("  ");
        assertEquals("I2P Router Console", t("I2P Router Console"));
        brand("Example");
        assertEquals("Example Router Console", t("I2P Router Console"));
    }
}
