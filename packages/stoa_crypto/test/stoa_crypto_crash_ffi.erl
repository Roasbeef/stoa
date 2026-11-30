%% Test only. It runs a function in its own process. If the function
%% crashes, it returns what OTP would report: the reason, with its stack
%% trace and arguments, formatted the two ways that logs use. Gleam cannot
%% catch a crash.
%%
%% The process catches the crash itself and exits with what it caught. OTP
%% would log an uncaught one, and those reports would fill the test output.
-module(stoa_crypto_crash_ffi).

-export([crash_report/1, badly_called_mac/1]).

crash_report(Fun) ->
    {Pid, Ref} = spawn_monitor(fun() ->
        try Fun() of
            _ -> exit(no_crash)
        catch
            Class:Reason:Stack -> exit({crashed, Class, Reason, Stack})
        end
    end),
    receive
        {'DOWN', Ref, process, Pid, {crashed, Class, Reason, Stack}} ->
            Crash = {Class, Reason, Stack},
            {ok, unicode:characters_to_binary(
                   io_lib:format("~p~n~w~n", [Crash, Crash]))};
        {'DOWN', Ref, process, Pid, no_crash} ->
            {error, nil}
    end.

%% What OTP does when nothing checks the data first. A test calls it to show
%% that a crash report really contains a key that leaks.
badly_called_mac(Key) -> crypto:mac(hmac, sha256, Key, <<1:3>>).
