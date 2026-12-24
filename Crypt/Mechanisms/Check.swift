/*
  Crypt

  Copyright 2025 The Crypt Project.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

import Foundation
import Security
import CoreFoundation
import os.log

class Check: Crypt {

  @objc func run() {
    cryptLog("Starting run of Crypt.Check...", log: checkLog, type: .default)

    // Nothing here may put a keychain dialog on the login window.
    var interactionAllowed = DarwinBoolean(false)
    SecKeychainGetUserInteractionAllowed(&interactionAllowed)
    SecKeychainSetUserInteractionAllowed(false)
    defer { SecKeychainSetUserInteractionAllowed(interactionAllowed.boolValue) }

    // check for ServerUrl
    let serverURL = (getPref(key: .ServerURL) as? NSString) ?? nil

    guard let username = self.username
      else { allowLogin(); return }
    guard let password = self.password
      else { allowLogin(); return }
    let the_settings = NSDictionary.init(dictionary: ["Username": username, "Password": password])
    // check for SkipUsers Preference
    let skipUsers: Bool = getSkipUsers(username: username as String)
    // Get status on encryption.
    guard let fdestatus = fileVaultStatus() else {
      allowLogin()
      return
    }
    let fvEnabled: Bool = fdestatus.encrypted
    let decrypting: Bool = fdestatus.decrypting
    let filepath = prefString(.OutputPath)
    cryptLog("OutPutPlist Preferences is set to %{public}@", log: checkLog, type: .default, String(describing: filepath))

    if decrypting {
      // If we are decrypting we can't do anything so we can just log in
      cryptLog("We are Decrypting! Not much we can do, exiting for safety...", log: checkLog, type: .error)
      allowLogin()
      return
    }

    if fvEnabled {
      // FileVault is enabled, checks for things to do if FileVault is enabled should be done here.

      // Check for RotateUsedKey Preference
      let rotateKey = prefBool(.RotateUsedKey)
      cryptLog("RotateUsedKey Preferences is set to %{public}@", log: checkLog, type: .default, String(describing: rotateKey))

      // Check for RemovePlist Preferences
      let removePlist = prefBool(.RemovePlist)
      cryptLog("RemovePlist Preferences is set to %{public}@", log: checkLog, type: .default, String(describing: removePlist))

      let useKeychain = prefBool(.StoreRecoveryKeyInKeychain)
      let generateKey = prefBool(.GenerateNewKey)
      claimPendingKeys(outputPath: filepath)

      if shouldGenerateKey(presence: keyPresence(useKeychain: useKeychain, outputPath: filepath),
                           username: username as String, useKeychain: useKeychain, removePlist: removePlist,
                           rotateUsedKey: rotateKey, generateNewKey: generateKey,
                           rotatedKey: prefBool(.RotatedKey)) {
        cryptLog("Conditions for making a new key have been met. Attempting to generate a new key...", log: checkLog, type: .default)
        do {
          try rotateRecoveryKey(the_settings, filepath: filepath) {
            if generateKey {
              cryptLog("We've rotated the key and GenerateNewKey was True, setting to RotatedKey to avoid multiple generations", log: checkLog, type: .default)
              _ = setPref(key: .RotatedKey, value: true)
            }
          }
        } catch let error as NSError {
          cryptLog("Caught error trying to rotate recovery key: %{public}@", log: checkLog, type: .error, error.localizedDescription)
        }
        allowLogin()
        return
      }

      cryptLog("All checks for an encrypted machine have passed, Allowing Login...", log: checkLog, type: .default)
      allowLogin()
      return
    // end of fvEnabled
    } else if skipUsers {
      cryptLog("Logged in User is in the Skip List... Not enforcing FileVault...", log: checkLog, type: .error)

      allowLogin()
      return
    } else if serverURL == nil {
      // Should we acutally do this?
      cryptLog("Couldn't find ServerURL Pref choosing not to enable FileVault...", log: checkLog, type: .error)
      allowLogin()
      return
    }
    cryptLog("FileVault is not enabled, attempting to enable...", log: checkLog, type: .default)
    do {
      try _ = enableFileVault(the_settings, filepath: filepath)
    } catch let error as NSError {
      cryptLog("Caught error trying to Enable FileVault: %{public}@", log: checkLog, type: .error, String(describing: error.localizedDescription))
    }

    allowLogin()
    return
  }
}
