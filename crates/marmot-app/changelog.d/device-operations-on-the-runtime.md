### Breaking changes

- Removed the 19 methods of `AccountManager` for linked devices, sign-ins and peer keys, such as `linked_devices` and
  `answer_sign_in`. Call the method of the same name on `MarmotAppRuntime`, which takes the same arguments and gives the
  same answer. The bindings do not change (mdk#4936).
