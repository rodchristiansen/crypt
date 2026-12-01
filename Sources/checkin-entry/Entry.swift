import CryptCheckin

@main
enum Entry {
  static func main() async {
    await CheckinCLI.run(arguments: Array(CommandLine.arguments.dropFirst()))
  }
}
