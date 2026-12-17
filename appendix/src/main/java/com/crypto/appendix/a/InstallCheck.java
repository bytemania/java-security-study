package com.crypto.appendix.a;

import java.security.Provider;
import java.security.Security;

/** Reports whether BC is installed, its version, its JAR and its precedence. */
class InstallCheck {
    static void main() {
        Provider bc = Security.getProvider("BC");
        if (bc == null) {
            IO.println("BC is not installed");
            return;
        }
        IO.println(bc.getName() + " " + bc.getVersionStr());
        IO.println(bc.getClass().getProtectionDomain().getCodeSource()
                .getLocation().getPath().replaceAll(".*/", ""));
        int position = 1;
        for (Provider p : Security.getProviders()) {
            if (p == bc) IO.println("Position: " + position);
            position++;
        }
    }
}
