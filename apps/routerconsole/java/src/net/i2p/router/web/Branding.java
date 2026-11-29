package net.i2p.router.web;

import net.i2p.CoreVersion;

/**
 *  The name and version this variant of I2P shows in the router console.
 *
 *  Display only. Nothing here is sent to other routers or to any server:
 *  on the network a Snowveil router must look exactly like any other I2P
 *  router, with the same version string, network ID and protocols.
 *
 *  @since 0.9.72
 */
public final class Branding {

    public static final String NAME = "Snowveil";
    public static final String VERSION = "0.1.0";

    private Branding() {}

    /** such as "Snowveil 0.1.0, based on I2P 2.14.1" */
    public static String getFullName() {
        return NAME + ' ' + VERSION + ", based on I2P " + CoreVersion.VERSION;
    }
}
