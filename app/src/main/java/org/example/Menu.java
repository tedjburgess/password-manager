package org.example;

import java.io.Console;
import java.security.GeneralSecurityException;

public class Menu {
    public static void runMenus() throws GeneralSecurityException {
        openingMenu();
    }
    
    private static void openingMenu() throws GeneralSecurityException {
        Console console = System.console();

        System.out.println("  ___                              _ \n" + //
                        " | _ \\__ _ _______ __ _____ _ _ __| |\n" + //
                        " |  _/ _` (_-<_-< V  V / _ \\ '_/ _` |\n" + //
                        " |_| \\__,_/__/__/\\_/\\_/\\___/_| \\__,_|\n" + //
                        " |  \\/  |__ _ _ _  __ _ __ _ ___ _ _ \n" + //
                        " | |\\/| / _` | ' \\/ _` / _` / -_) '_|\n" + //
                        " |_|  |_\\__,_|_||_\\__,_\\__, \\___|_|  \n" + //
                        "                       |___/         ");
        System.out.println("Type menu to access menu and quit to quit!.");
        String username = console.readLine("USERNAME: ").trim();
        if (username.toLowerCase().equals("menu")) {
            //open menu
        }
        if (username.toLowerCase().equals("quit")) {
            System.exit(0); 
        }
                   
        
        char[] password = console.readPassword("PASSWORD: ");
        UserService userService = new UserService(username);
        boolean signIn = userService.signIn(password);
        if (signIn == false) {
            return;
        } else if (signIn == true) {
                //Show passwords
        }
        
    }
}
